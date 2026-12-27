# spawn-sec-review - defensive security-review plug-in (SPAWN|plasma v2.2, Stage 3)

Stdlib-only Python 3. Static, read-only review of local code and config for your own repos or for repos you
have written authorization to review. It never executes target code, never fetches anything, never probes
remote hosts, and writes nothing into the target.

## Usage

    bin/spawn-sec-review --target <local_path> --self-repo [--format json|text] [--no-fail-on-findings]
                         [--out <report_path>] [--advisory-db <local_advisories.json>]
    bin/spawn-sec-review --target <local_path> --auth-file scope.json [--format json]
    python3 packages/spawn-sec-review --target <local_path> --self-repo

Exit codes: `0` no HIGH/CRITICAL findings (or `--no-fail-on-findings`), `1` HIGH/CRITICAL findings (or the
summary failed the Complexity Gate), `2` scope refusal or usage error.

## Scope rules (`scope.py`)

`--self-repo` and `--auth-file` are attestations by the operator: the tool cannot prove who owns a repo or who
wrote an auth file. What it enforces is scope: the target must be local, must exist, must stay inside the
attested root, and may not reach outside it through symlinks.

- `--target` must be an explicit, existing local file or directory.
- Plus either `--self-repo` (own repos) or `--auth-file <scope.json>` (written authorization).
- With `--self-repo` the target itself may not be a symlink to another location (`SYMLINK_ESCAPE`), and a
  filesystem root is refused (`TARGET_TOO_BROAD`).
- An auth file `scope_paths` entry that covers a filesystem root or the home folder is refused
  (`AUTH_SCOPE_TOO_BROAD`).
- A scope that is a shared system root (`/tmp`, `/var`, `/home`, `/opt`, `/srv`, `/mnt`, `/usr/local` and
  similar) or lies inside an operating system folder (`/etc`, `/root`, `/usr`, `/proc`, `/sys`, `/dev`,
  `/boot`, `/var/log`, `C:\Windows`, `C:\Program Files` and similar) is refused: `AUTH_SCOPE_SENSITIVE` for auth
  files, `TARGET_SENSITIVE` for `--self-repo`. Project folders below the shared roots (`/tmp/project`,
  `/var/www/site`) still work.
- Optional signer: set `SPAWN_SEC_REVIEW_AUTH_KEY` and every auth file must carry `"signature"`, the
  HMAC-SHA256 hex of the file's other fields as canonical JSON. Create it with
  `python3 -c 'import json,os,scope; d=json.load(open("scope.json")); d["signature"]=scope.sign_auth(d, os.environ["SPAWN_SEC_REVIEW_AUTH_KEY"]); print(json.dumps(d))'`
  from this folder. A missing, wrong or stale signature is refused with `AUTH_SIGNATURE_INVALID`. Without the
  key, auth files are operator attestations, as before.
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
| SEC-004 | HIGH | secret assembled from split fragments (see below) |
| DEP-001 | advisory severity | dependency version affected by an advisory in the offline advisory DB |
| DEP-002 | LOW | unpinned or wildcard dependency (`*`, `latest`, bare name, no version) |
| DEP-003 | MEDIUM | dependency over `http://` / `git+http://`, or git source without a commit hash |

Placeholders such as `EXAMPLE`, `CHANGEME`, `your-key-here`, `<...>`, `${...}` are skipped. Every snippet is
scrubbed with `plasma_core.guards.scrub` plus extra masking, so raw secret values are not emitted.

## Split secrets (SEC-004)

Detects credentials that no single fragment contains in full:

- Python (`ast`): `"sk-" + "proj-" + "..."`, adjacent literals `"sk-proj-" "..."`, `"".join([...])` (literal
  list or same-scope list variable), same-scope variable concatenation (`p = "sk-proj-"; k = p + "..."`),
  and f-strings with a literal prefix and/or tail.
- JS/TS/shell and other text (token reassembly): `+` concatenation, template literals, `[...].join("")`,
  shell quote splitting (`"sk-""proj-..."`), and shell expansion of a variable holding a prefix.
- Key tails: a secret-named variable assigned a prefix-named variable (or provider prefix fragment) plus a
  long tail, and a high-entropy tail stored in a tail/part-named variable while a provider prefix fragment
  is assigned in the same file.

Recognized kinds: OpenAI/Anthropic-style `sk-`, GitHub, Slack, AWS, Google, Stripe-style, JWT, canaries.
Placeholder fragments (`EXAMPLE`, `your-...`, `<...>`, ...) are ignored. The finding carries only the rule,
kind, file, line and a redacted preview such as `sk-...[REDACTED]`; the reconstructed value is never emitted.

## Report export

- `--format text|json` (default `text`, unchanged output).
- `--out <path>` writes the formatted report to a new file (parent directories are created), or replaces an
  earlier report from this tool, and keeps the same exit code. The report is still printed to stdout. A
  symlink, a directory, a FIFO, socket or device (1.2.1: checked with `lstat` and `S_ISREG`, and the file is
  opened non-blocking, so a FIFO never hangs the run), a denied path, a path inside the reviewed target, or
  any other existing file is refused with `OUT_REFUSED`, exit 2. An unwritable path gives `OUT_UNWRITABLE`,
  exit 2. Known limits: a symlinked parent directory of a new report file is followed, and an existing file
  that starts with this tool's report header is treated as an earlier report and replaced.
- JSON keeps all legacy fields (`tool`, `version`, `scope`, `counts`, `summary` text, `gate`, `exit_code`)
  and adds `schema_version`, `target`, `summary_stats` (`total`, `by_severity`, `passed`), and
  `dependencies`. `passed` is true when the exit code is 0. Each finding has `rule_id`, `severity`,
  `category`, `file`, `line`, `message`, `remediation` (plus the scrubbed `snippet`).

## Dependency checks (offline)

Parses `requirements*.txt`, `pyproject.toml` (PEP 621 dependencies, optional dependencies, dependency
groups, Poetry dependencies), `package.json` and `package-lock.json` (lockfile v1 and v2/v3 layouts).
Declared versions are compared with a built-in offline advisory table of well-known advisories (pyyaml,
urllib3, requests, cryptography, jinja2, pillow, django, flask, lodash, minimist, axios, jsonwebtoken, tar).
Version comparison is numeric and understands `==`, `<`, `<=`, `>`, `>=`, `!=`, `~=`, `==x.y.*`, Poetry
`^`/`~`, and npm `^`, `~`, `||`, hyphen and `x` ranges. A range is flagged when any version it allows is
affected, so an unpinned dependency of an affected package is reported as both DEP-002 and DEP-001.

Results are labeled `offline_advisory_db` with the table snapshot date. Nothing is fetched; this is not a
live NVD/OSV lookup. `--advisory-db <json>` replaces the built-in table with a local file: a list, or an
object with `snapshot` and `advisories`, each entry needing `id`, `ecosystem` (`PyPI` or `npm`), `package`,
`affected` (comma-joined range), and optionally `fixed`, `severity`, `summary`. An invalid file gives
`ADVISORY_DB_INVALID`, exit 2.

## plasma_core integration

- `guards`: `scrub` for snippets and output, `PathGuard`/`DEFAULT_DENY` for root containment and sealed paths.
- `evidence`: `EvidenceLedger` builds the manifest (files, line counts, symbols) of scanned files.
- `hooks.pre_output`: runs the Complexity Gate on the generated summary against that manifest and the measured
  counts, then scrubs it. Gate result is reported as `gate`.

## Limits

Split-secret detection follows only simple same-scope assignments; values built across functions, from
function return values, or with `%`/`.format` are not reassembled. Unquoted shell assignments are tracked,
but unquoted `$VAR` expansions outside double quotes are not. Lock files other than `package-lock.json`
(poetry.lock, Pipfile.lock, yarn.lock) are not parsed. Manifests over 1 MB are skipped like other files.

Regex/AST heuristics only; no data-flow analysis. Python calls are read from the AST, so `shell=True` inside a
string literal (for example a template that generates code) is not flagged. Containment checks are detected
by keywords (`realpath`, `commonpath`, `startswith`, ...) in the enclosing function.

## Tests

    python3 -m unittest -v packages/spawn-sec-review/tests/test_spawn_sec_review.py
    python3 -m unittest -v packages/spawn-sec-review/tests/test_sec_review_upgrade.py

## Staged changes (2026-12-24, review copy)

- Code-pattern rules (CODE-001 to CODE-007, PERM-001, PERM-003 to PERM-006, PERM-008, INPUT-004, INPUT-005)
  no longer match text inside Python string literals or comments, and no longer match Markdown or reStructuredText
  documentation. Secret rules still scan strings and documentation.
- SEC-003 no longer treats token counter names (history_tokens, tokens_saved, token_count) as secrets, and no longer
  treats an unquoted identifier on the right-hand side in Python code as a literal.
- Inline ignore: a comment `spawn-sec-review: ignore` on a line, or a comment-only line directly above it, suppresses
  findings on that line. Add rule ids to limit it, for example `spawn-sec-review: ignore PERM-001, SEC-003`.
  Suppressed findings are kept out of the report; review ignore comments during audits.
- PROMPT-001 (MEDIUM): a prompt file (prompt.txt, system_prompt.md, instructions.txt and similar names) is flagged when
  it states no instruction priority and no rule that outside content is data.
