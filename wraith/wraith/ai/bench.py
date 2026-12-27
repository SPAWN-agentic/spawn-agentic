"""Threads benchmark for the local model: wraith ai bench --threads 3 4 --runs 3.

Loopback only, same engine as ask. For each threads value it starts
llama-server with that -t, warms it up (load time is not counted), then runs
the same short prompt N times and reports time to first token, total time and
llama-server's own tokens/s (from the streamed "timings" when present).
The monitor is paused while it runs.
"""

from __future__ import annotations

import statistics
import time
from dataclasses import replace
from pathlib import Path

from wraith.ai.engine import LlamaEngine
from wraith.monitor.pause import monitor_paused

PROMPT = [
    {"role": "system", "content": "You are WRAITH, a brief offline defensive analyst."},
    {"role": "user", "content": "In three short lines, what does a startup-entry finding mean?"},
]


def run_bench(home: Path, settings, threads: int, runs: int, *, max_tokens: int = 64,
              engine_factory=LlamaEngine, clock=time.monotonic) -> list[dict]:
    tuned = replace(settings, threads=int(threads), stream=True, max_tokens=int(max_tokens))
    engine = engine_factory(home, tuned)
    rows = []
    try:
        with monitor_paused(home, (tuned.request_timeout_seconds + 60) * (runs + 1), enabled=tuned.pause_monitor, reason="bench"):
            t_load = clock()
            engine.ensure_started()
            load_s = clock() - t_load
            for run in range(1, runs + 1):
                first = []
                start = clock()
                text = engine.chat(PROMPT, max_tokens=max_tokens, on_token=lambda _d: first.append(clock()) if not first else None)
                end = clock()
                timings = engine.last_timings or {}
                gen_s = (end - first[0]) if first else None
                rows.append({
                    "threads": int(threads),
                    "run": run,
                    "load_s": round(load_s, 2) if run == 1 else None,
                    "ttft_s": round(first[0] - start, 2) if first else None,
                    "total_s": round(end - start, 2),
                    "gen_tok_s": timings.get("predicted_per_second") or (round(len(text) / 4 / gen_s, 2) if gen_s else None),
                    "prompt_tok_s": timings.get("prompt_per_second"),
                    "gen_tokens": timings.get("predicted_n"),
                    "source": "llama-server timings" if timings else "estimate (chars/4)",
                })
    finally:
        engine.stop(reason="bench done")
    return rows


def summarize(rows: list[dict]) -> list[dict]:
    out = []
    for threads in sorted({r["threads"] for r in rows}):
        mine = [r for r in rows if r["threads"] == threads]
        def med(key):
            values = [r[key] for r in mine if isinstance(r.get(key), (int, float))]
            return round(statistics.median(values), 2) if values else None
        out.append({"threads": threads, "runs": len(mine), "median_ttft_s": med("ttft_s"),
                    "median_total_s": med("total_s"), "median_gen_tok_s": med("gen_tok_s"),
                    "median_prompt_tok_s": med("prompt_tok_s")})
    return out
