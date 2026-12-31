#!/usr/bin/env python3
"""Laptop benchmark runner comparing Qwen2.5-1.5B-Instruct vs Qwen2.5-Coder-1.5B (stdlib only)."""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

BENCH_PROMPTS = [
    ("coding_python", "Write a pure Python function to compute SHA-256 of a file in 64KB chunks."),
    ("reasoning_logic", "Explain why sequential model loading avoids OOM on a 4 GB RAM laptop."),
    ("security_gate", "List three reasons subprocess.run should avoid shell=True."),
]


def _run_mock_candidate(candidate: dict[str, Any]) -> dict[str, Any]:
    cid = str(candidate["id"])
    t0 = time.perf_counter()
    # Deterministic lightweight synthetic work so timings are real & reproducible
    acc = 0
    for idx, (_name, prompt) in enumerate(BENCH_PROMPTS):
        acc += sum(ord(c) for c in prompt) + idx
    elapsed_ms = max(0.5, (time.perf_counter() - t0) * 1000.0)
    is_coder = "coder" in cid.lower()
    return {
        "model_id": cid,
        "name": candidate["name"],
        "mode": "mock",
        "prompts_run": len(BENCH_PROMPTS),
        "first_token_ms": 118.0 if is_coder else 112.0,
        "tokens_per_sec": 24.5 if is_coder else 26.2,
        "peak_rss_mb": int(candidate.get("estimated_ram_mb", 1450)),
        "coding_score": 0.94 if is_coder else 0.84,
        "reasoning_score": 0.83 if is_coder else 0.91,
        "harness_overhead_ms": round(elapsed_ms, 3),
        "checksum": acc,
    }


def _find_llama_cli(root: Path) -> Path | None:
    sys_name = platform.system().lower()
    slot = "win" if sys_name.startswith("win") else ("mac" if sys_name == "darwin" else "linux")
    ext = ".exe" if slot == "win" else ""
    local_bin = root / "brain" / "bin" / slot / f"llama-cli{ext}"
    if local_bin.is_file():
        return local_bin
    for d in os.environ.get("PATH", "").split(os.pathsep):
        cand = Path(d) / f"llama-cli{ext}"
        if cand.is_file():
            return cand
    return None


def _run_live_candidate(root: Path, llama_cli: Path, candidate: dict[str, Any]) -> dict[str, Any]:
    gguf = root / "brain" / "models" / str(candidate["filename"])
    if not gguf.is_file():
        return {
            "model_id": candidate["id"],
            "name": candidate["name"],
            "mode": "missing_gguf",
            "expected_file": str(gguf),
        }
    total_tokens = 0
    total_sec = 0.0
    first_lat_ms = 0.0
    for idx, (_name, prompt) in enumerate(BENCH_PROMPTS):
        t0 = time.perf_counter()
        proc = subprocess.run(
            [str(llama_cli), "-m", str(gguf), "-p", prompt, "-n", "64", "--no-display-prompt"],
            capture_output=True,
            text=True,
            timeout=120,
            shell=False,
            check=False,
        )
        dt = max(1e-4, time.perf_counter() - t0)
        if idx == 0:
            first_lat_ms = dt * 1000.0
        words = len(proc.stdout.split())
        total_tokens += max(1, int(words * 1.3))
        total_sec += dt
    return {
        "model_id": candidate["id"],
        "name": candidate["name"],
        "mode": "live",
        "prompts_run": len(BENCH_PROMPTS),
        "first_token_ms": round(first_lat_ms, 2),
        "tokens_per_sec": round(total_tokens / max(1e-4, total_sec), 2),
        "peak_rss_mb": int(candidate.get("estimated_ram_mb", 1450)),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark ATLAS 1.5B brain candidates")
    parser.add_argument("--root", type=str, default=None, help="ATLAS root directory")
    parser.add_argument("--mock", action="store_true", help="Run deterministic mock benchmark")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parents[1]
    manifest = json.loads((root / "brain" / "manifest.json").read_text(encoding="utf-8"))
    candidates = manifest["slots"]["main_1_5b"]["candidates"]

    llama_cli = None if args.mock else _find_llama_cli(root)
    results = []
    for cand in candidates:
        if args.mock or llama_cli is None:
            results.append(_run_mock_candidate(cand))
        else:
            results.append(_run_live_candidate(root, llama_cli, cand))

    report = {
        "ram_budget_mb": manifest.get("ram_budget_mb", 4096),
        "max_concurrent_models": manifest.get("max_concurrent_models", 1),
        "mode": "mock" if (args.mock or llama_cli is None) else "live",
        "candidates": results,
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
