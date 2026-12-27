# WRAITH v2 Bug & Tuning Log

## 2026-12-17
- **Slash-separated repetition loop on vague/unrouted prompts (`test self`):**
  - Observed: Typing `test self` in WRAITH AI tab bypassed the code-first router, hit the 0.5B model directly, and triggered an uppercase slash-delimited repetition loop (`DEFENSE/STATE/REPORT/SEARCH/.../WENT/ACROSS/THROUGH/INTO/...`) until `max_tokens=150` cut it off.
  - Planned fixes for next pass:
    1. Route `test self` / `self check` / `self-check` deterministically to the self-check runner in the code-first router.
    2. Inspect and clean up the lite doctrine prompt (avoid slash-chained uppercase token patterns) and tune sampling (`repeat_penalty` / temperature) for 0.5B stability on ambiguous prompts.

## 2026-12-23 - FIXED (CAT Harness v1)
- **Slash-separated repetition loop on vague/unrouted prompts (`test self`):**
  1. Deterministic self-check routing: `test self`, `self check`, `self-check`, `self test`, `self-test`, `run self check`, `run self-check` now route in `wraith/ai/router.py` to the internal self-check `wraith/ai/selfcheck_ai.py` (router, guard/scrubber, calculator, state store, config, monitor pause). Zero model calls, no child process in `wraith/ai/`. `self-check report` still reads the stored report.
  2. Lite prompt cleanup: the shipped lite doctrine (`doctrine_lite.txt`, MEASURED 124 Qwen tokens) and the lite system prompt (doctrine + lite tool help, MEASURED 172 Qwen tokens) contained no slash-chained uppercase pattern (`[A-Z]{2,}/[A-Z]{2,}/[A-Z]{2,}`), so they are unchanged. The micro template the model sees for unrouted prompts did contain `FACT/HYPOTHESIS`; `wraith/ai/templates.py` now says `FACT or HYPOTHESIS`.
  3. Sampling: default `temperature` 0.3 -> 0.2; `top_p` 0.9 and `top_k` 40 added (configurable as `ai.top_p`, `ai.top_k`, sent in the engine payload). `repeat_penalty` stays 1.15 because existing v2 tests pin it. `guard.LoopDetector` now also stops a reply containing a slash-delimited run of 6+ uppercase tokens (`DEFENSE/STATE/REPORT/SEARCH/...`).
- **Also added:** `?` / `!` / `! note` / `? state` deterministic commands and the local `.txt` state file (`<data dir>/wraith_state.txt`), via `wraith/cat/` (vendored SPAWN|wraith CAT_harness v1, outside `wraith/ai/`). Mutating `!` actions go through the existing one-time owner confirmation phrase.
- **Files changed:** `wraith/ai/router.py`, `wraith/ai/assistant.py`, `wraith/ai/guard.py`, `wraith/ai/settings.py`, `wraith/ai/engine.py`, `wraith/ai/templates.py`; new `wraith/ai/selfcheck_ai.py`, `wraith/cat/`, `tests/test_cat_harness_v1.py`.
- **MEASURED verification (Linux):** full suite 405 passed, 2 skipped (was 348 passed, 2 skipped; 57 new). Lite system prompt 172 -> 172 Qwen tokens; first prompt for `test self` 185 -> 186 (the +1 is `or` replacing `/`). The 0.5B model itself was not run; loop behaviour on the laptop is not yet MEASURED.
- **Backup before edits:** a local tar.gz snapshot taken before the edits.
- **Rule/Test:** Deterministic self-check routing in `wraith/ai/router.py` (`wraith/ai/selfcheck_ai.py`), slash-repetition loop breaker in `wraith/ai/guard.py` (`LoopDetector`), and template cleanup in `wraith/ai/templates.py`; regression tests in `tests/test_cat_harness_v1.py` and `packages/spawn-wraith/tests/test_spawn_wraith.py`.
