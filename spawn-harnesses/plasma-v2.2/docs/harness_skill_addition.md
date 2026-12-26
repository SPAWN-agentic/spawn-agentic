## 6. Galaxy mechanics (local, on demand)
- Bug-to-Rule (R&D): closed bugs need `Rule/Test:` (test/lint/guard) or `non-automatable: <reason>` (`tools/bug_to_rule.py`).
- Spike/Ship (both): spike never publishes; ship needs tests, clean leak scan, size/token caps, sign-off (`plasma-gate mode`).
- Script-first routines (both): silent when unchanged (`tools/script_first_routine.py`).
- Sprint pulse (Production, off by default): mandatory `--expires-at` (`tools/sprint_pulse.py`).
- Demo-to-Skill (both): capture a repeated manual flow once as a skill/script.
Details: `docs/GALAXY_MECHANICS.md`.
