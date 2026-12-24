# SPAWN|plasma v2.2

Stdlib-only Python 3 harness core from SPAWN Agentic. Rewrites and deduplicates the v2.1.2 drop-in modules (hooks, external verifiers, failure compiler, goal state, difficulty routing) into one clean core and adds the deterministic **Complexity Gate**.

## Layout

- `plasma_core/complexity_gate.py` : Deterministic Complexity Gate (`run_complexity_gate(text, evidence, config) -> GateReport`)
- `plasma_core/textnorm.py` : Unicode folding and joiner stripping used by the Complexity Gate
- `plasma_core/guards.py` : Secret/PII scrubbing (`scrub`), `StopGuard` (same error twice), `PathGuard`, `MEASURED`/`MODELED` check
- `plasma_core/evidence.py` : `EvidenceLedger` (real command results + file/symbol manifest)
- `plasma_core/hooks.py` : `pre-step`, `post-step`, `pre-output` JSON hooks + router & schema/citation checks
- `plasma_core/legacy.py` : Failure compiler, goal state, tier routing, external verifier
- `plasma_core/cli.py`, `bin/plasma-gate` : CLI (`gate|hook <stage>|scrub|evidence|mode|version`; exit 0 = pass, 1 = gate fail, 2 = error)
- `plasma_core/modes.py` : spike and ship build modes (`evaluate_mode`; spike never publishes)
- `tools/` : Bug-to-Rule, script-first routine, and sprint pulse helpers
- `docs/GALAXY_MECHANICS.md` : the five Galaxy mechanics
- `packages/spawn-sec-review/` : Authorized local defensive security-review plug-in (`--self-repo` or valid `--auth-file` required; refuses remote URLs/IPs/hostnames)
- `tests/` : unit tests for the core, Complexity Gate, and Galaxy mechanics

## Galaxy mechanics

Five local, stdlib-only mechanics. Details are in [docs/GALAXY_MECHANICS.md](docs/GALAXY_MECHANICS.md).

1. Bug-to-Rule: every closed bug needs a `Rule/Test:` line or a `non-automatable:` reason (`tools/bug_to_rule.py`).
2. Spike vs ship: spike never publishes; ship needs passing tests, a clean leak scan, size and token caps, and human sign-off (`bin/plasma-gate mode`).
3. Script-first routines: recurring checks run as a script and stay silent when nothing changed (`tools/script_first_routine.py`).
4. Bounded sprint telemetry pulse: off by default, and `--expires-at` is mandatory (`tools/sprint_pulse.py`).
5. Demo-to-skill capture: record a repeated manual workflow once, then keep it as a skill or script.

## Quick Start

From the repository root:

```bash
cd spawn-harnesses/plasma-v2.2
./selfcheck.sh
```

Python API:

```python
from plasma_core import run_complexity_gate
```
