# spawn-sec-review - defensive security-review plug-in (SPAWN|plasma v2.2, Stage 3)

Stdlib-only Python 3. Static, read-only review of local code and config for your own repos or for repos you
have written authorization to review. It never executes target code, never fetches anything, never probes
remote hosts, and writes nothing into the target.

## Usage

Run these from `spawn-harnesses/plasma-v2.2/`:

    bin/spawn-sec-review --target <local_path> --self-repo [--format json|text] [--no-fail-on-findings]
    bin/spawn-sec-review --target <local_path> --auth-file scope.json [--format json]
    python3 packages/spawn-sec-review --target <local_path> --self-repo

Exit codes: `0` no HIGH/CRITICAL findings (or `--no-fail-on-findings`), `1` HIGH/CRITICAL findings (or the
summary failed the Complexity Gate), `2` scope refusal or usage error.

## Scope rules (hard guard, `scope.py`)

- `--target` must be an explicit, existing local file or directory.
- Plus either `--self-repo` (own repos) or `--auth-file <scope.json>` (written authorization).
- The auth file must contain `authorized_by` (string), `date`, `scope_paths` (list of existing local paths,
  relative ones resolve against the auth file's folder) and `expires_at` (ISO date or datetime; a bare date
  is valid through the end of that day). Missing, malformed, expired, future-dated, or out-of-scope
  authorizations are refused.
- Refused with a structured JSON refusal and exit 2: URLs (any scheme, `www.`), IP addresses (v4/v6, with
  port), hostnames, `host:port`, scp-style `user@host:path`, UNC paths, missing targets, the sealed paths
  denied by `plasma_core.guards.PathGuard`, and symlinks (the target or anything under it) that resolve
  outside the authorized root. Internal symlinks are allowed but never followed.
- Skipped while walking: `.git`, caches, virtualenvs, `node_modules`; binary files and files over 1 MB.

Example auth file:

    {"authorized_by": "Repo Owner", "date": "2026-12-20", "scope_paths": ["/path/to/client-repo"],
     "expires_at": "2027-01-31"}

## Check catalog

| Rule | Severity | What it flags |
|---|---|---|
| SEC-001 | CRITICAL | PEM private key material |
| SEC-002 | HIGH | credential/token literal (AWS, GitHub, Slack-style, Stripe-style, Google, JWT, bearer, sk-) |
| SEC-003 | HIGH | hardcoded secret assignment, including in `.env` |
| ENV-001 | MEDIUM | `.env` file present in the tree |
| CODE-001 | HIGH | subprocess with `shell=True` |
| CODE-002 | HIGH | `os.system` / `os.popen` |
| CODE-003 | HIGH | `eval(` / `exec(` |
| CODE-004 | HIGH | `pickle.load(s)` |
| CODE-005 | HIGH | `yaml.load` without SafeLoader |
| CODE-006 | HIGH | SQL built with f-string, `%`, `+` or `.format` in `execute` |
| CODE-007 | HIGH | `curl`/`wget` piped into a shell |
| PERM-001 | HIGH | `chmod 0777/0666`, `0o777`, `0o666`, `a+w`, `o+w` |
| PERM-002 | MEDIUM | world-writable file on disk |
| PERM-003 | HIGH | wildcard CORS origin with credentials |
| PERM-004 | MEDIUM | wildcard CORS origin |
| PERM-005 | HIGH | `verify=False` |
| PERM-006 | MEDIUM | debug mode enabled |
| PERM-007 | HIGH | bind to `0.0.0.0` with debug on or no auth marker in the file |
| PERM-008 | HIGH | hardcoded weak/default password |
| INPUT-001 | MEDIUM | `open()` on a non-literal path, no containment check in the function |
| INPUT-002 | MEDIUM | `os.path.join()` with a non-literal part, no containment check in the function |
| INPUT-003 | MEDIUM | subprocess arg that is a variable or a command string |
| INPUT-004 | HIGH | `tarfile.extractall()` without member validation or `filter="data"` |
| INPUT-005 | HIGH | `zipfile.extractall()` without member validation |
| HYG-001 | LOW | unpinned dependency (`requirements*.txt`, `pyproject.toml`) |
| HYG-002 | MEDIUM | `http://` URL in config/manifest (localhost and schema namespaces skipped) |
| HYG-003 | HIGH | `.env` tracked in `.git/index` or not listed in `.gitignore` |
| HYG-004 | LOW | no LICENSE at target root |
| HYG-005 | LOW | no SECURITY.md at target root |

Placeholders such as `EXAMPLE`, `CHANGEME`, `your-key-here`, `<...>`, `${...}` are skipped. Every snippet is
scrubbed with `plasma_core.guards.scrub` plus extra masking, so raw secret values are not emitted.

## plasma_core integration

- `guards`: `scrub` for snippets and output, `PathGuard`/`DEFAULT_DENY` for root containment and sealed paths.
- `evidence`: `EvidenceLedger` builds the manifest (files, line counts, symbols) of scanned files.
- `hooks.pre_output`: runs the Complexity Gate on the generated summary against that manifest and the measured
  counts, then scrubs it. Gate result is reported as `gate`.

## Limits

Regex/AST heuristics, not data-flow analysis. Python calls are read from the AST, so `shell=True` inside a
string literal (for example a template that generates code) is not flagged. Containment checks are detected
by keywords (`realpath`, `commonpath`, `startswith`, ...) in the enclosing function.

## Tests

    python3 -m unittest -v packages/spawn-sec-review/tests/test_spawn_sec_review.py

Run that command from `spawn-harnesses/plasma-v2.2/`.
