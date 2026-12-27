# WRAITH AI (3.0: phases 1 and 2)

A local, offline, read-only analyst. It runs a llama.cpp `llama-server` child
process on **127.0.0.1 only**, reads WRAITH data through read-only tools, and
answers in the doctrine's format. It cannot change anything.

## What is in this build

| Part | Where | Notes |
|---|---|---|
| Engine adapter | `wraith/ai/engine.py`, `net.py` | Starts `llama-server` on first use, stops it after `ai.idle_seconds` idle, on window close, and at the end of every CLI `ask`. Loopback is asserted on every URL; the HTTP opener ignores system proxies. stdlib `urllib` only. |
| Model check | `wraith/ai/verify.py` | SHA-256 must be set and must match, or the model is not loaded. The full hash runs on every load (V3.1.1). `<data>\ai\verified.json` only records the last verified hash for status displays. |
| Profiles | `config.json` → `ai.models` | Swappable named models (`general` now, `code` later, a bigger one after a RAM upgrade). `wraith ai model use <name>` switches. |
| Library (RAG) | `wraith/ai/library.py` | `<data>\library\index.db`. txt, md, html, pdf, common code files. ~800-char chunks, 150 overlap. SQLite FTS5 bm25, or a pure-Python BM25 if FTS5 is missing. `Retriever` interface for embeddings later. |
| Doctrine | `wraith/ai/doctrine.txt` → `<data>\ai\doctrine.txt` | Shipped default copied on first use. Edit the copy; delete or empty it to go back to the default. |
| Read-only tools | `wraith/ai/tools.py` | Allowlist: `list_findings`, `recent_events`, `verify_audit`, `defense_state`, `selfcheck_report`, `search_library`. Run on a `mode=ro` + `query_only` SQLite connection. Anything else is refused and logged. |
| Audit | `wraith/ai/audit.py` | `ai.prompt`, `ai.tool`, `ai.tool.refused`, `ai.answer`, `ai.error` in the hash-chained audit log (actor `ai`). Long text is split into numbered parts with a SHA-256 of the whole. `ai.feed` and `ai.model.*` are owner events. |
| Window | `wraith/dashboard/aitab.py` | "AI" tab: state line (IDLE / LOADING MODEL / READY / THINKING / ERROR), chat log, input, Unload button. Requests run on a worker thread. |
| Phases 3–4 | `wraith/ai/future.py` | `SelfUpgrade` and `HostActions` raise `NotImplementedError`. Disabled; not reachable from the AI. |

## Tool-call protocol

The model writes, on its own line:

```
<tool>{"name": "list_findings", "args": {"severity": "high"}}</tool>
```

WRAITH parses at most 4 calls per reply and 3 rounds per question, checks
each name against the allowlist and each argument against the tool's
argument list, runs it read-only, and sends back `TOOL RESULTS`. A refused
call is answered with `REFUSED (...)` and logged as `ai.tool.refused`.

## Config

```json
"ai": {
  "enabled": true,
  "server": "",
  "active_model": "general",
  "models": {
    "general": {"path": "general.gguf", "sha256": "<64 hex>", "ctx": 2048, "threads": 4, "mmap": true}
  },
  "port": 0,
  "idle_seconds": 600,
  "startup_seconds": 180,
  "max_tokens": 400,
  "temperature": 0.3,
  "context_chunks": 3
}
```

- `server` empty means `<data>\ai\llama-server.exe`. Relative paths resolve under `<data>\ai\`.
- `port` 0 picks a free loopback port each start.
- `server_sha256` (optional, 64 hex): when set, `llama-server` starts only if its SHA-256 matches.
- `pdftotext_sha256` (optional, 64 hex): when set, `pdftotext` runs only if its SHA-256 matches.
- `mmap` true (default) lets Windows page the model from disk instead of
  committing it all to RAM, which suits 4 GB machines. Set false only if
  you see mmap errors.
- The server is launched as: `llama-server -m <model> --host 127.0.0.1 --port <p> -c <ctx> -t <threads> -np 1 [--no-mmap]`.

## Hardware notes (Pentium N5030, 4 GB)

- Use a llama.cpp **CPU build without AVX** (SSE4.2 only). An AVX build
  exits at once with an illegal-instruction error; WRAITH reports
  "llama-server exited during startup" and points at `<data>\ai\llama-server.log`.
- Use a small quantized model (about 0.5–1.5B parameters, Q4) so it fits in
  ~0.5 GB free RAM. Expect a few tokens per second.
- Keep `ctx` at 2048 and `threads` at 4.

## Limits

- The window tab and CLI answer one question at a time; there is no
  multi-turn memory between questions (keeps the 2048-token context free).
- Retrieval is keyword (BM25). It finds words, not meaning.
- PDF needs `pdftotext` (on PATH or `<data>\ai\pdftotext.exe`, at an absolute path in a folder
  other accounts cannot write to, and matching `pdftotext_sha256` when set) or the
  optional `pypdf` package; otherwise PDFs are skipped with a logged warning.
- The model can be wrong. Answers label FACT vs HYPOTHESIS and cite sources;
  check the evidence before approving the NEXT ACTION.

## v2 (AI 3.1.0): lite, streaming, code router, guardrails

Order for every question: (1) an exact confirmation phrase you typed,
(2) the code router (no model call), (3) the model.

- **Code router** (wraith/ai/router.py): calculator (ast, no eval; 1/0 and
  9**9**9 answered safely), rank/sort (ascending vs descending wording),
  live laptop stats (CPU, RAM, commit, top processes, Defender status,
  read-only), WRAITH's own read-only tools (findings, audit check, defense
  state, self-check, recent events), and LaptopOpt: measure and drift log run
  on request (read-only); apply/enforce/rollback only after you type the
  one-time phrase shown (dashboard), or via wraith optimize <action> which
  asks you to type the action word. The model has no route to any of these.
  Open questions (why/explain/should I...) go to the model.
- **Model fallback**: lite doctrine (172 Qwen tokens, MEASURED) plus a
  micro template (10-17 tokens), max_tokens 150, repeat_penalty 1.15, Qwen
  stop strings, at most 1 tool round, tool results capped at 600 chars,
  streaming, whole-request deadline ai.request_timeout_seconds, monitor
  paused during generation (always resumed).
- **Tool calls**: <tool>{...}</tool>, <tool_call>{...}</tool_call> and bare
  JSON {"name":..., "arguments":...} are all parsed, checked against the same
  read-only allowlist, and stripped from the answer.
- **Guardrails**: every answer (router or model) has tool markup and chat
  tokens stripped, repeated lines collapsed and secrets scrubbed before it is
  shown or written to the audit log (ai.scrub records what was removed). The
  same refused tool error twice stops the loop (ai.stop).
- **Threads**: ai.threads (0 = profile value, default 4). Benchmark with
  wraith ai bench --threads 3 4 --runs 3.

New ai keys (all optional): repeat_penalty, stop, stream,
request_timeout_seconds, doctrine (lite|full), max_tool_rounds,
tool_result_chars, threads, router, pause_monitor, optimizer_pack,
optimizer_log. Defaults changed: max_tokens 400 -> 150, context_chunks 3 -> 1.
