# SPAWN|(lite)

Standalone SPAWN Agentic package: an ultra-light harness around a small or weak model.

This package is independent. It does not import `plasma_core` and does not depend on `plasma-v2.2/`. From the repository root it lives at `spawn-harnesses/spawn-lite/`.

## What it does

- Keeps the model on text (or `{"answer": ...}` JSON).
- Validates output schema in Python.
- Runs caller-supplied, allowlisted commands and records real evidence.
- Stops after the same error twice.
- Applies a local stdlib output gate and scrubs secret-shaped values.

## Layout

- `lite_runner.py` — `LiteRunner`, prompt assembly, schema parse
- `local_runtime.py` — self-contained stop-guard, evidence ledger, scrub, and output gate
- `prompt.txt` — tiny always-on prompt
- `measure_prompts.py` — prompt size helper
- `tests/` — unit tests

## Run

```bash
PYTHONPATH=spawn-harnesses/spawn-lite python3 -m unittest discover -s spawn-harnesses/spawn-lite/tests -v
python3 spawn-harnesses/spawn-lite/measure_prompts.py
```
