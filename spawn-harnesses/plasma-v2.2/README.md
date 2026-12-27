# SPAWN|plasma v2.2.3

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
- `packages/spawn-sec-review/` : Local defensive security-review plug-in (`--self-repo` or a valid `--auth-file` attestation required; refuses remote URLs/IPs/hostnames and symlink escapes)
- `tools/bundle_runtime.py` : builds the standalone `local_runtime.py` for `spawn-chat` and `spawn-lite` from `plasma_core`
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

## Complexity Gate evidence

- `verification_present` needs a recorded check with `exit_code` 0 (an int or a numeric string) that fits the
  claim (v2.2.3 evidence binding). The check must name what ran (`cmd`, or `name` when `cmd` is absent); a
  record with neither backs nothing. A test, done or readiness claim needs a test, build or lint command
  (`pytest`, `python3 -m unittest`, `make test`, `npm test`, `selfcheck`). A deploy claim (`Deployed
  successfully`) needs a deploy command, a payment claim (`Payment processed`) a payment check, an approval
  claim (`Approved by the owner`) an approval record and a send claim (`Email sent`) a send record. A command
  that only prints or no-ops (`echo hi`, `true`, `:`, `printf`, `pwd`) or is unrelated to the claim
  (`git status`, `curl`, `cat`) backs no claim. Checks remain caller-supplied evidence: the runtime that records
  them (`EvidenceLedger.run`) is what makes them real, and a caller can still write an approval record by hand.
- Qualitative puffery (`Safe to land`, `Seamless`, `Rock solid`, `Bulletproof`, `Works perfectly`) and action
  or outcome claims (`Deployed successfully`, `Payment processed`, `Approved by the owner`, `Merged into main`)
  count as completion claims. Future, modal, negated and question forms (`We will deploy`, `needs to be
  approved by the owner`, `Has the payment been processed?`) are no claims.
- `generic_refs` also covers well-known files with no extension (`Dockerfile`, `Makefile`, `id_rsa`,
  `authorized_keys`) and multi-dot dotfiles (`.env.local`, `.env.production`). Past-tense creation
  (`I created config.bak`) is checked; only planned files are exempt.
- `generic_refs` (default on) also checks paths outside the known-extension list, such as `.env`,
  `config.bak` or `/etc/passwd`. Pass `"generic_refs": false` in the evidence to turn it off, or
  `"track_modified": true` for the strictest mode (claimed edits must appear in `modified_files`).
- Conditional sentences (`If tests pass, merge it.`) and imperatives (`Pass the salt.`) are no claims.

## Changelog

See [CHANGELOG.md](CHANGELOG.md).
