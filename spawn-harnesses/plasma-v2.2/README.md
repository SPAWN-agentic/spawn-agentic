# SPAWN|plasma v2.2

Stdlib-only Python 3 harness core from SPAWN Agentic. Rewrites and deduplicates the v2.1.2 drop-in modules (hooks, external verifiers, failure compiler, goal state, difficulty routing) into one clean core and adds the deterministic **Complexity Gate**.

## Layout

- `plasma_core/complexity_gate.py` — Deterministic Complexity Gate (`run_complexity_gate(text, evidence, config) -> GateReport`)
- `plasma_core/guards.py` — Secret/PII scrubbing (`scrub`), `StopGuard` (same error twice), `PathGuard`, `MEASURED`/`MODELED` check
- `plasma_core/evidence.py` — `EvidenceLedger` (real command results + file/symbol manifest)
- `plasma_core/hooks.py` — `pre-step`, `post-step`, `pre-output` JSON hooks + router & schema/citation checks
- `plasma_core/legacy.py` — Failure compiler, goal state, tier routing, external verifier
- `plasma_core/cli.py`, `bin/plasma-gate` — CLI (`gate|hook <stage>|scrub|evidence|version`; exit 0 = pass, 1 = gate fail, 2 = error)
- `packages/spawn-sec-review/` — Authorized local defensive security-review plug-in (`--self-repo` or valid `--auth-file` required; refuses remote URLs/IPs/hostnames)
- `tests/` — unit tests for the core and Complexity Gate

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
