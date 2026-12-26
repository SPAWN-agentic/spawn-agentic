# Galaxy mechanics in SPAWN|plasma

Five mechanics adapted from a 72-hour bot-team build challenge. All are local, stdlib-only Python tools.
Nothing here schedules, publishes, or sends anything. Exit codes follow the core convention:
0 = pass / no change, 1 = check failed, 2 = usage or input error.

| # | Mechanic | Team | Tool |
|---|----------|------|------|
| 1 | Bug-to-Rule ("shift left") | R&D | tools/bug_to_rule.py |
| 2 | Two-tier build modes (spike vs ship) | Both | plasma_core/modes.py, bin/plasma-gate mode |
| 3 | Script-first routines | Both | tools/script_first_routine.py |
| 4 | Bounded sprint telemetry pulse | Production primary | tools/sprint_pulse.py |
| 5 | Demo-to-skill capture | Both | process only (below) |

## 1. Bug-to-Rule (R&D)
Every closed bug becomes a deterministic test, lint rule, or guard, not another line of prompt prose.
Each closed/resolved/fixed entry in a markdown bug log needs a line:
    - Rule/Test: tests/test_save.py::test_crash
    - Rule/Test: non-automatable: <reason>
A heading (## ...) is one entry; in a log with no headings, each top-level bullet is one entry.
Status comes from the title or a Status: line.

    python3 tools/bug_to_rule.py BUG_LOG.md            # exit 1 lists the offending entry titles
    python3 tools/bug_to_rule.py BUG_LOG.md --allow-missing --json

## 2. Spike vs Ship (both teams)
- spike: local/sandboxed fast iteration. allow_publish is always false; --publish is refused.
- ship: allow_publish is true only if tests passed, leak scan clean, size (bytes) and tokens are within
  their caps, and a human sign-off flag is present. Missing evidence counts as not met.

    bin/plasma-gate --mode spike
    bin/plasma-gate mode spike --publish                          # exit 1, blocked
    bin/plasma-gate mode ship --tests-passed --leak-clean \
        --size-bytes 12000 --size-cap 20000 --tokens 900 --token-cap 1500 --signoff
    bin/plasma-gate mode ship --evidence evidence.json            # same fields as JSON

Python: from plasma_core.modes import evaluate_mode. Existing plasma-gate commands are unchanged.

## 3. Script-first routines (both teams)
Recurring checks run as a script first. The wrapper hashes the normalised output and compares it with a
local state file. No change: silent, exit 0. Change or tripped threshold: one compact JSON line.

    python3 tools/script_first_routine.py --state .state/lint.json -- python3 -m unittest -q
    python3 tools/script_first_routine.py --state .state/m.json --threshold errors=0 -- ./check.sh
    python3 tools/script_first_routine.py --state .state/c.json --callable my_checks:run

Thresholds: KEY=VALUE trips when the metric > VALUE; KEY<=VALUE trips when <. Metrics are read from JSON
fields, "key=value" lines, or a single-number output. Exit 1 if the wrapped check itself fails.
Call a model only when the output says CHANGED.

## 4. Bounded sprint telemetry pulse (Production primary, off by default)
For active launches or pilots only. --expires-at (ISO-8601 UTC) is mandatory; after it the pulse prints
EXPIRED and exits 3 without reading anything, so it cannot turn into a permanent job. Unchanged metrics:
silent. Otherwise at most 5 lines of deltas plus anomaly flags (errors up, or a metric down >= 25%).

    python3 tools/sprint_pulse.py --snapshot now.json --previous last.json --expires-at 2027-01-05T00:00:00Z
    # exit 0 ok, 3 EXPIRED, 4 anomaly flagged

Any schedule for #3 or #4 is added only with the owner's OK and must carry an end date.

## 5. Demo-to-skill capture (both teams)
Turn a repeated manual workflow into a reusable skill or script instead of re-explaining it in chat.
1. Record: do the workflow once and keep the exact steps, commands, inputs, and outputs.
2. Distill: drop one-off details; keep ordered steps, decision points, file paths, and the done check.
3. Make deterministic: move every step a script can do into a script; leave judgment steps as short prose.
4. Verify: replay the skill on a fresh run; it passes only if the output matches the recorded result.
5. Save: one short skill file (trigger in its description, steps, verification). Update it when a step fails.
Best for recurring ops and onboarding flows; skip it for one-off tasks.
