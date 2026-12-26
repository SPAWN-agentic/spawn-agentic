---
name: "software-engineer"
description: "Use when code needs to be written, fixed, refactored, reviewed, or verified: scope and acceptance criteria first, a safe working tree, a minimal root-cause diff, a deterministic verification gate, and an evidence-backed report."
---
# Software engineering skill

From Spawn Agentic.

This skill is standalone. It needs no other skill. The verification gate lives at `scripts/swe_gate.py` (Python 3, standard library only).

## Model

Deterministic-first engineering: the model is the brain, the scripts and tests are the nervous system. Reasoning decides what to change and why; deterministic checks decide whether the change is done. A claim is only as good as the command, exit code, and output behind it.

## Workflow

1. **Scope and acceptance criteria.** Before touching code, write a one-line plan: what changes, which files, and how success will be measured (tests, exit codes, expected output). Confirm scope with the owner when the change is not already approved.
2. **Backup and safe working tree.** Check `git status` (or copy the target to a timestamped backup) before editing. Work on a branch or copy; never overwrite originals you cannot restore.
3. **Subtract before add.** Remove dead code, unused imports, and redundant checks before adding new code. Prefer the smallest change that fixes the root cause.
4. **Minimal root-cause diff.** Trace the symptom to the first place the system went wrong and fix it there. Do not patch around symptoms or bundle unrelated changes.
5. **Deterministic verification gate.** Run the gate and the project's test suite:
   ```
   python3 scripts/swe_gate.py <target> --run-tests "python3 -m unittest discover -s tests"
   python3 scripts/swe_gate.py <target> --json
   ```
   Exit codes: `0` pass, `1` findings or failed tests, `2` invalid arguments, missing target, or runtime error. Treat exit `2` as not verified.
6. **Evidence-backed report.** Report the exact commands run, their exit codes, observed pass/fail counts, the list of changed files, and anything left unverified or open.

## Hard engineering rules

- **No shell-string execution or unsafe deserialization.** Never introduce `shell=True`, `os.system`, `os.popen`, `eval`, `exec`, or `pickle.loads`/`pickle.load` on untrusted data. Use `subprocess` with an argv list (`shell=False`) and safe parsers such as `json`, `ast.literal_eval`, or `shlex.split`.
- **Strict path and symlink boundaries.** Resolve paths with `os.path.realpath` and confirm the result stays inside the allowed root with `os.path.commonpath`. Reject `..` traversal, null bytes, and symlinks that resolve outside the root.
- **Scrub secrets before logs, state files, or commits.** Redact credentials in ASCII form and in disguised forms: Cyrillic, Greek, and fullwidth look-alike letters, invisible characters, and percent-encoded URL tokens (including encoded parameter names such as `%74oken=`). Never commit credentials; load them from the environment or a secret store.
- **Stop after the same error twice.** If the same error occurs twice, stop retrying, and report the error verbatim with what was tried.
- **Never fabricate results.** Do not invent test counts, benchmarks, or verification claims. Report a check as passed only when its observed exit code is `0`, and quote the counts the tool printed.
- **Human approval for irreversible actions.** Get explicit human approval before destructive git operations (`reset --hard`, `clean -fd`, force push, `--no-verify`), pushes, pull request merges, or production deploys.

## Gate checks

`scripts/swe_gate.py` scans a file or directory and reports:

| Code | Meaning |
| --- | --- |
| `SHELL_TRUE` | A call passes `shell=True` (found via the Python AST). |
| `OS_SYSTEM`, `OS_POPEN` | `os.system()` or `os.popen()` call. |
| `EVAL`, `EXEC` | `eval()` or `exec()` call. |
| `PICKLE_LOAD` | `pickle.load()` or `pickle.loads()` call. |
| `HARDCODED_SECRET` | Possible credential, including homoglyph and percent-encoded forms. The value is never printed. |
| `SYMLINK_ESCAPE` | A symlink resolves outside the target root. |
| `STRAY_CACHE` | A `__pycache__` or `.pytest_cache` directory is present. |
| `PARSE_ERROR` | A Python file could not be parsed, so its call scan was skipped. |

Unsafe-call checks use the Python AST, so comments, docstrings, and string mentions do not trigger them. Secret checks run on each raw line, on an NFKC-normalized, invisible-stripped, confusable-folded copy, and on up to five rounds of percent-decoding.

## Tests

```
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```
