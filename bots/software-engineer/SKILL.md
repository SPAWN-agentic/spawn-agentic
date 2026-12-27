---
name: "software-engineer"
description: "Use when code needs to be written, fixed, refactored, reviewed, or verified: scope and acceptance criteria first, a safe working tree, a minimal root-cause diff, an OWASP-aligned security checklist, a deterministic verification gate, and an evidence-backed report."
---
# Software engineering skill

From Spawn Agentic. Version 1.1.1.

This skill is standalone. It needs no other skill. The verification gate lives at `scripts/swe_gate.py` (Python 3, standard library only) and its tests live at `tests/test_swe_gate.py`.

## First run introduction

The first time this skill goes live with a new owner, introduce it once in plain words, then wait for the first task:

> Hi, I am your software engineering assistant. I scope each change before I touch code, back up the working tree, make the smallest fix that addresses the root cause, check the change against the OWASP Cheat Sheet Series checklist, and run a deterministic gate plus your tests before I call anything done. Every report lists the exact commands, exit codes, and test counts. I ask before any push, merge, deploy, or destructive git command. What should we build or fix first?

Ask which repository, branch, and test command to use if the owner has not said. Skip the introduction on later sessions.

## Model

Deterministic-first engineering: the model is the brain, the scripts and tests are the nervous system. Reasoning decides what to change and why; deterministic checks decide whether the change is done. A claim is only as good as the command, exit code, and output behind it.

## Workflow

1. **Scope and acceptance criteria.** Before touching code, write a one-line plan: what changes, which files, and how success will be measured (tests, exit codes, expected output). Confirm scope with the owner when the change is not already approved.
2. **Backup and safe working tree.** Check `git status` (or copy the target to a timestamped backup) before editing. Work on a branch or copy; never overwrite originals you cannot restore.
3. **Subtract before add.** Remove dead code, unused imports, and redundant checks before adding new code. Prefer the smallest change that fixes the root cause.
4. **Minimal root-cause diff.** Trace the symptom to the first place the system went wrong and fix it there. Do not patch around symptoms or bundle unrelated changes.
5. **Security checklist.** Walk the OWASP checklist below for every input, output, file, network call, and secret the change touches.
6. **Deterministic verification gate.** Run the gate and the project's test suite:
   ```
   python3 scripts/swe_gate.py <target> --run-tests "python3 -m unittest discover -s tests"
   python3 scripts/swe_gate.py <target> --json
   python3 scripts/swe_gate.py <target> --strict
   ```
   Exit codes: `0` pass, `1` findings or failed tests, `2` invalid arguments, missing target, or runtime error. Treat exit `2` as not verified. Read every finding and every entry in `skipped` before you report.
7. **Evidence-backed report.** Report the exact commands run, their exit codes, observed pass and fail counts, the list of changed files, and anything left unverified or open.

## OWASP Cheat Sheet Series engineering checklist

### Input validation and injection defense
- Validate input on the server against an allowlist of type, length, format, and range.
- SQL: use parameterized queries or an ORM binding (`cur.execute("SELECT * FROM t WHERE id = ?", (uid,))`). Never build SQL with f-strings, `%`, `.format()`, or `+`. Allowlist any identifier (table or column name) that must be dynamic.
- OS commands: call `subprocess` with an argv list and `shell=False`. Avoid `os.system`, `os.popen`, `subprocess.getoutput`, `asyncio.create_subprocess_shell`, `pty.spawn`, `eval`, `exec`, and dynamic lookups such as `getattr(builtins, name)`. Never pass `shell` through a variable or a `**kwargs` dict.
- XML: parse untrusted XML with `defusedxml`, or with lxml `XMLParser(resolve_entities=False, no_network=True)`.

### Output encoding and XSS defense
- Encode output for its context (HTML body, attribute, URL, JavaScript, CSS). Keep template autoescaping on (`autoescape=True` or `select_autoescape`).
- Write text with `textContent`. Avoid `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `dangerouslySetInnerHTML`, `v-html`, the template `safe` filter, and `mark_safe` or `Markup` on dynamic input. When raw HTML is required, sanitize it with a vetted library first.

### SSRF and path traversal defense
- Outbound requests: allowlist schemes (`https`) and hosts, resolve the host and block loopback, private, link-local, and cloud metadata addresses (`169.254.169.254`, `metadata.google.internal`, `100.100.100.200`, `fd00:ec2::254`), disable or re-validate redirects, and set timeouts.
- File paths: canonicalize with `Path(base, name).resolve()` or `os.path.realpath`, then confirm containment with `is_relative_to` or `os.path.commonpath`. Reject `..` segments, null bytes, absolute paths from users, and symlinks that leave the root.

### Deserialization, cryptography, and transport security
- Deserialize untrusted data only with safe formats: `json`, `yaml.safe_load`, `ast.literal_eval`. Avoid `pickle`, `marshal`, `dill`, `shelve`, `jsonpickle`, `yaml.load` without `SafeLoader`, `numpy.load(allow_pickle=True)`, and `torch.load` without `weights_only=True`.
- Generate tokens, keys, salts, and nonces with `secrets` (`secrets.token_urlsafe`, `secrets.token_hex`). Use `random` only for non-security work.
- Hash with SHA-256 or stronger; store passwords with Argon2id, scrypt, or bcrypt; encrypt with AES-GCM or ChaCha20-Poly1305. Avoid MD5 and SHA-1 for security (mark checksum use with `usedforsecurity=False`), DES, 3DES, RC4, Blowfish, and ECB mode.
- Keep TLS verification on. Never ship `verify=False`, `ssl._create_unverified_context`, `CERT_NONE`, `check_hostname = False`, `rejectUnauthorized: false`, `curl -k`, or `wget --no-check-certificate`.

### Secrets management and static gate
- Load credentials from the environment or a secret store. Never hardcode keys, tokens, passwords, connection strings, or private keys, and never print them.
- Scrub secrets before logs, state files, or commits, including disguised forms: look-alike letters, invisible characters, percent encoding, base64, and split string concatenation.
- Never pipe a download into a shell. Download, verify a checksum or signature, then run.
- Run `scripts/swe_gate.py` before finishing. Inspect every flagged, unreadable, oversized, binary, or skipped file by hand.

## Hard engineering rules

- **Strict path and symlink boundaries.** Resolve paths and confirm the result stays inside the allowed root. Reject traversal, null bytes, and symlinks that resolve outside the root.
- **Stop after the same error twice.** If the same error occurs twice, stop retrying, and report the error verbatim with what was tried.
- **Never fabricate results.** Do not invent test counts, benchmarks, or verification claims. Report a check as passed only when its observed exit code is `0`, and quote the counts the tool printed.
- **Human approval for irreversible actions.** Get explicit human approval before destructive git operations (`reset --hard`, `clean -fd`, force push, `--no-verify`), pushes, pull request merges, or production deploys.

## Gate checks

`scripts/swe_gate.py` scans a file or directory. Python checks use the AST, so comments, docstrings, and string mentions do not trigger them. Other file types use line rules.

| Code | Meaning |
| --- | --- |
| `SHELL_TRUE` | `shell=` is anything other than a literal False, including variables and `**kwargs` dicts. |
| `OS_SYSTEM`, `OS_POPEN`, `SHELL_EXEC` | Shell-string execution (`os.system`, `os.popen`, `getoutput`, `create_subprocess_shell`). |
| `PTY_SPAWN` | `pty.spawn` call. |
| `PROCESS_EXEC` | `os.exec*`, `os.spawn*`, or `os.posix_spawn*` call, including `from os import execv`. |
| `CTYPES_EXEC` | libc `system`, `popen`, or `exec*` reached through `ctypes`. |
| `NETWORK_FETCH_EXEC` | `curl` or `wget` run from a subprocess argv list or inside a `sh -c` string. |
| `EVAL`, `EXEC` | `eval()` or `exec()`, including calls reached through import aliases, assignment aliases (`ev = eval`, `sp = subprocess`), `getattr`, `importlib`, or `sys.modules`. Locally defined functions with the same name are ignored. |
| `DYNAMIC_EXEC` | Dynamic lookup of eval, exec, system, popen, or similar through `getattr`, `__builtins__`, `__dict__`, or `globals()`. |
| `PICKLE_LOAD`, `UNSAFE_DESERIALIZE` | pickle family, marshal, dill, shelve, jsonpickle, unsafe yaml, pandas, numpy, or torch loaders. |
| `SQL_INJECTION` | Formatted or concatenated SQL reaching `execute`, `executemany`, `executescript`, `raw`, `read_sql`, or `sqlalchemy.text`. |
| `SSRF_METADATA`, `SSRF_INTERNAL`, `SSRF_USER_URL` | Requests to metadata, loopback, or link-local hosts, or to request-derived URLs with no visible validation. |
| `XSS_SINK` | Unsafe HTML sinks in JavaScript, templates, or Python. |
| `XXE_PARSER` | XML parser without entity hardening. |
| `PATH_TRAVERSAL` | Literal `../` or request input reaching a file sink with no containment check. |
| `WEAK_HASH`, `WEAK_CIPHER`, `WEAK_RANDOM` | MD5 or SHA-1, weak ciphers or ECB, `random` used for tokens, keys, or passwords. |
| `TLS_VERIFY_DISABLED` | Certificate or hostname verification turned off. |
| `CURL_PIPE_SHELL` | `curl` or `wget` output piped into a shell or interpreter (shell scripts, Dockerfiles, notebook shell lines, subprocess argv lists). |
| `HARDCODED_SECRET` | Possible credential: 40+ token formats (including dotted and separator variants), credential assignments in code, JSON, YAML, and docs, URL and Basic credentials, session ids, wallet keys, recovery phrases, connection strings, Luhn-valid cards, IBANs, and disguised forms. The value is never printed. |
| `SYMLINK_ESCAPE`, `STRAY_CACHE` | Symlink outside the root; stray `__pycache__` or `.pytest_cache`. |
| `PARSE_ERROR`, `NOTEBOOK_ERROR` | A Python file or notebook could not be parsed, so its code scan is incomplete. |
| `BINARY_CONTENT`, `UTF16_FILE`, `OVERSIZED_FILE` | NUL bytes, UTF-16 text, or a file over the size cap. Secrets are still scanned; the file is reported so a person reviews it. |
| `SPECIAL_FILE`, `UNREADABLE_FILE` | FIFO, socket, device, or unreadable file. |
| `SKIPPED_BINARY` | With `--strict`, a binary file type that was not scanned. Without `--strict` it is listed under `skipped`. |

Coverage: `.py`, `.pyw`, `.pyi`, and extensionless files with a Python shebang get the AST scan; `.ipynb` code cells are extracted and scanned, and their `!` lines get the shell rules; shell scripts, Dockerfiles, and Makefiles get the shell rules. Options: `--json`, `--strict`, `--max-bytes N`, `--run-tests "<cmd>"`, `--exclude GLOB`, `--allow GLOB[:CODE]`, `--allowlist FILE`, `--include-vcs`, `--version`.

Version control folders (`.git`, `.hg`, `.svn`) are skipped by default; `--include-vcs` scans them. `--exclude` drops matching paths from the scan. `--allow` and `--allowlist` mark matching findings as allowlisted, optionally for one code only, so a fixture folder can pass while every other finding still fails the gate. Allowlisted findings stay visible under `allowlisted` in JSON output and as [ALLOWLISTED] in text output. Nothing is allowlisted by default.

The gate is a fast static seatbelt. A pass means none of these patterns were found. Pair it with code review, tests, and a history scanner for repositories you own.

## Tests

```
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```
