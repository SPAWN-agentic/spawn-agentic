# SPAWN|(lite)

Standalone SPAWN Agentic package: an ultra-light harness around a small or weak model.

This package is independent. It does not import `plasma_core` and does not depend on `plasma-v2.2/`. From the repository root it lives at `spawn-harnesses/spawn-lite/`.

## What it does

- Keeps the model on text (or `{"answer": ...}` JSON).
- Validates output schema in Python.
- Runs caller-supplied, allowlisted commands and records real evidence. An empty or missing allowlist runs
  nothing. Commands run with `shell=False` in `root`, which is a working folder and no sandbox: allowlisting an
  interpreter such as `python3` lets the caller run any code with your permissions.
- Scrubs and neutralizes the `FACTS` block and rejects JSON output with unexpected keys.
- Stops after the same error twice.
- Applies a local stdlib output gate and scrubs secret-shaped values.

## Layout

- `lite_runner.py`: `LiteRunner`, prompt assembly, schema parse
- `local_runtime.py`: generated, self-contained copy of the plasma-v2.2 stop-guard, evidence ledger, scrub and output gate (rebuild with `plasma-v2.2/tools/bundle_runtime.py`)
- `prompt.txt`: tiny always-on prompt
- `measure_prompts.py`: prompt size helper
- `tests/`: unit tests

## Run

```bash
PYTHONPATH=spawn-harnesses/spawn-lite python3 -m unittest discover -s spawn-harnesses/spawn-lite/tests -v
python3 spawn-harnesses/spawn-lite/measure_prompts.py
```
