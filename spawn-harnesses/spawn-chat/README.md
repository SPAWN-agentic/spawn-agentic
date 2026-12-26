# SPAWN|(chat)

Standalone SPAWN Agentic package: a deterministic conversational harness for general or weaker chat models.

This package is independent. It does not import `plasma_core` and does not depend on `plasma-v2.2/`. From the repository root it lives at `spawn-harnesses/spawn-chat/`.

## What it does

- Resolves instruction conflicts with a fixed priority: governing constraint, safety gate, task requirement, user preference.
- Selects only relevant conversation history within a token budget.
- Runs a local stdlib output gate instead of an always-on model self-audit.
- Scrubs secret-shaped values from prompts and answers.

## Layout

- `chat_harness.py`: public API (`resolve_instructions`, `select_context`, `build_prompt`, `check_answer`)
- `local_runtime.py`: generated, self-contained copy of the plasma-v2.2 gate, scrubber and marker neutralizer (rebuild with `plasma-v2.2/tools/bundle_runtime.py`)
- `prompt.txt`: lean always-on prompt
- `bench_chat.py`: measured fixture benchmark
- `measure_prompts.py`: prompt size helper
- `tests/`: unit tests

## Trust model

- Only instructions passed through `trusted_instructions` (or with `runtime_trusted=True`) may hold the
  `GOVERNING_CONSTRAINT` or `SAFETY_GATE` level. Caller instructions that claim them, with or without a
  `source`, are downgraded to `USER_PREFERENCE`.
- Instruction ids and topics may not contain line breaks or control characters.
- History `kind` and `project` are trusted metadata: the runtime sets them, because a `decision` item is
  pinned. Items from another project are dropped unless `allow_cross_project=True`.

## Run

```bash
PYTHONPATH=spawn-harnesses/spawn-chat python3 -m unittest discover -s spawn-harnesses/spawn-chat/tests -v
PYTHONPATH=spawn-harnesses/spawn-chat python3 spawn-harnesses/spawn-chat/bench_chat.py
python3 spawn-harnesses/spawn-chat/measure_prompts.py
```
