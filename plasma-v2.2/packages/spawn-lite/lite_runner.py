"""SPAWN|(lite) v2.2 ultra-light harness: hard-code Python wrapper around a small/weak model.

The model only writes text (optionally a JSON object {"answer": ...}). Everything else is deterministic
Python from plasma_core: schema validation, command execution with evidence capture, repeat-error stop,
and the Complexity Gate post-filter. The model never runs commands itself.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from plasma_core.complexity_gate import run_complexity_gate  # noqa: E402
from plasma_core.evidence import EvidenceLedger  # noqa: E402
from plasma_core.guards import PathGuard, Stop, StopGuard, scrub  # noqa: E402

PROMPT_PATH = os.path.join(HERE, "prompt.txt")
SCHEMA = {"required": {"answer": "str"}}


def load_prompt():
    with open(PROMPT_PATH) as f:
        return f.read()


def build_prompt(task, facts=()):
    parts = [load_prompt().rstrip()]
    if facts:
        parts.append("FACTS:\n" + "\n".join("- " + f for f in facts))
    parts.append("TASK:\n" + scrub(task)[0])
    return "\n\n".join(parts) + "\n"


def parse_output(raw, require_json=False):
    """Accept a JSON object {"answer": str} (bare or fenced) or plain text. Returns (answer, problems)."""
    text = raw.strip()
    if text.startswith("\x60\x60\x60"):
        text = text.strip("\x60").strip()
        if text.lower().startswith("json"):
            text = text[4:].strip()
    if text.startswith("{"):
        try:
            obj = json.loads(text)
        except ValueError as e:
            return None, ["invalid JSON: %s" % e]
        if not isinstance(obj, dict):
            return None, ["output is not a JSON object"]
        missing = [k for k in SCHEMA["required"] if k not in obj]
        if missing:
            return None, ["missing key %s" % k for k in missing]
        if not isinstance(obj["answer"], str):
            return None, ["key answer should be str"]
        return obj["answer"], []
    if require_json:
        return None, ["output is not JSON"]
    return raw.strip(), [] if raw.strip() else ["empty output"]


class LiteRunner:
    """One task run. Commands are supplied by the caller (allowlisted, run inside root), never by the model."""

    def __init__(self, root=None, allowed_commands=None, require_json=False, gate_config=None):
        self.root = os.path.realpath(root or os.getcwd())
        self.allowed = set(allowed_commands or [])
        self.require_json = require_json
        self.gate_config = gate_config
        self.ledger = EvidenceLedger(self.root, PathGuard([self.root]))
        self.ledger.scan()
        self.stop = StopGuard()
        self.stopped = None

    def run_command(self, argv, timeout=60):
        """Run an allowlisted argv command and capture evidence. Returns the record, or None if stopped."""
        if self.stopped:
            return None
        if self.allowed and (argv[0] if argv else "") not in self.allowed:
            rec = self.ledger.record(" ".join(argv), 126, "", "command not allowlisted")
        else:
            rec = self.ledger.run(list(argv), shell=False, timeout=timeout)
        if not rec["passed"]:
            err = rec["stderr"] or rec["stdout"] or "exit %s" % rec["exit_code"]
            try:
                self.stop.step(error=err)
            except Stop as e:
                self.stopped = str(e)
        else:
            self.stop.step()
        return rec

    def finalize(self, model_output):
        """Schema-validate model output, scrub it, run the Complexity Gate. Returns result dict."""
        answer, problems = parse_output(model_output, self.require_json)
        if answer is None:
            return {"status": "REJECTED", "problems": problems, "answer": None}
        clean, found = scrub(answer)
        gate = run_complexity_gate(answer, self.ledger.to_dict(), self.gate_config)  # gate the raw answer so secrets are caught
        if self.stopped:
            status = "STOPPED"
        elif gate.passed and not problems:
            status = "PASS"
        else:
            status = "GATE_FAIL"
        return {"status": status, "answer": clean, "problems": problems, "scrub_findings": found,
                "stopped": self.stopped, "gate": gate.to_dict(),
                "evidence": {"checks": len(self.ledger.checks),
                             "passed_checks": sum(1 for c in self.ledger.checks if c["passed"]),
                             "files": len(self.ledger.files)}}

    def run(self, model_output, commands=()):
        for argv in commands:
            if self.run_command(argv) is None:
                break
        return self.finalize(model_output)
