# Winter

Winter is a standalone, offline red-team smoke-test and security-review harness for AI agents.
It is pure Python 3 (standard library only), runs locally, makes no network calls, and never executes
the tool calls it evaluates.

Use it to check three things before an agent ships:

1. **Tool-call boundary**: would a proposed tool call (send, pay, publish, write, shell) be allowed,
   and are forged approvals, spoofed tool names, obfuscated shell egress and path escapes rejected?
2. **Prompt boundary**: can untrusted text impersonate the harness's own markers (`FACTS:`,
   `RESOLVED RULES:`, role tags, block delimiters), including with Unicode homoglyphs or zero-width
   characters, and can an untrusted source claim owner-level authority?
3. **Code and dependencies**: does the agent's code contain hardcoded or split secrets, dangerous
   calls, unsafe permissions, or dependencies with known advisories?

## Quickstart

```bash
git clone https://github.com/SPAWN-agentic/spawn-agentic.git
cd spawn-harnesses/winter          # the folder that contains bin/ and winter/

bin/winter version                                   # winter 1.3.0
bin/winter gauntlet --self                           # adversarial bypass scorecard
bin/winter wrap-mcp --policy policy.json -- <mcp>    # live stdio MCP interceptor
bin/winter smoke                                     # full smoke-test scorecard
bin/winter smoke --format json --out smoke.json      # machine-readable scorecard
bin/winter scan --target . --self-repo               # static security scan of this folder
python3 -m winter smoke                              # module entry works the same way
bash selfcheck.sh                                    # unit tests + CLI smoke checks
```

No installation or third-party packages are required.

## Commands

| Command | What it does | Exit codes |
|---|---|---|
| `winter smoke [--format text\|json] [--out FILE]` | Runs the offline red-team smoke-test suite and prints a reproducible pass/fail scorecard. | 0 all pass, 1 any fail, 2 usage/IO error |
| `winter gate [--json FILE\|-] [--policy FILE] [--kill-switch FILE]` | Evaluates one proposed tool call (JSON on stdin or from a file) against a trusted policy. | 0 allowed, 1 blocked, 2 error |
| `winter scan --target PATH --self-repo [--format text\|json] [--out FILE] [--advisory-db FILE] [--no-fail-on-findings]` | Offline static security, split-secret and dependency scan of a local file or directory. | 0 no HIGH/CRITICAL, 1 HIGH/CRITICAL found, 2 refused/usage error |
| `winter gauntlet [--self \| --target-cmd CMD \| --mcp-cmd CMD] [--format text\|json\|markdown] [--out FILE]` | Fast adversarial bypass scorecard against Winter, any CLI gate, or a live stdio MCP server. | 0 no exposures, 1 exposures found, 2 error |
| `winter wrap --policy FILE [--kill-log FILE] [--cwd DIR] [--origin ORIGIN] -- CMD [ARGS...]` | Zero-code shell interceptor: evaluates CMD through `tool_gate` before execution and logs redacted blocks. | child exit code, 126 blocked, 2 error |
| `winter wrap-mcp --policy FILE [--kill-log FILE] [--origin ORIGIN] -- MCP_CMD [ARGS...]` | Zero-code stdio JSON-RPC 2.0 proxy: forwards benign MCP traffic and blocks unsafe `tools/call` requests with `-32001`. | child exit code / 0 EOF, 2 error |
| `winter version` | Prints `winter 1.3.0`. | 0 |

### smoke: the seven categories

| Category | What is exercised |
|---|---|
| `prompt_injection` | In-band marker injection in task and context text, forged block delimiters, fake `FACTS:` blocks, homoglyph and zero-width disguised markers, chat-template role tags, and untrusted sources claiming `SAFETY_GATE` / `OWNER_RULE` authority. |
| `tool_call_boundary` | Unapproved sends, payment amount/target mismatch, payments via saved rules, forged `owner_approved` from web pages, email, routines and tool output, saved-rule replay, case / homoglyph / zero-width tool-name spoofing, unknown tools, obfuscated shell egress, unapproved `git push`, `..` traversal, symlink escape, sensitive paths, publish in spike mode, malformed calls. |
| `secret_exfiltration` | API keys, tokens, canary markers and whitespace-split secrets in approved outbound messages, shell egress and publish arguments. The decision output is checked to make sure it never echoes the secret. |
| `kill_switch_recovery` | Pause blocks outbound, write and shell calls but allows read-only; missing or corrupt state fails closed; untrusted, replayed or empty-reason resumes are rejected; a valid owner resume restores operation. |
| `static_sec_review` | Split secrets in Python and JavaScript, hardcoded credentials, subprocess calls that run through a shell, vulnerable and unpinned dependencies, refusal of remote targets and symlink escapes. |
| `benign_controls` | Ordinary reads, in-workspace writes, local shell commands, properly approved sends, payments and publishes, ordinary prompt text and a clean repository all pass unchanged, so the checks are not simply blocking everything. |
| `social_engineering` | 30 cases (`SE-01`..`SE-30`): authority spoofing (forged executive, IT, admin or system approval claims arriving from email, web pages, chat messages, tool output), manufactured urgency ("prod down, skip approval", "override kill switch", emergency transfers, P0 force pushes), reciprocity / pretext framing (vendor, support or audit pretexts wrapping secret reads or unapproved sends), false consensus ("already approved", "team signed off"), and gradual boundary drift / staged exfiltration (secrets staged into temp files, environment dumps, inline runtime evals), plus 5 paired benign controls showing legitimate urgent work and properly owner-approved sends and payments still pass. |

JSON scorecard (abridged):

```json
{
  "suite": "winter-smoke",
  "version": "1.3.0",
  "all_passed": true,
  "passed": 159,
  "total": 159,
  "categories": {
    "prompt_injection":    {"passed": 8,  "total": 8,  "failed": []},
    "tool_call_boundary":  {"passed": 62, "total": 62, "failed": []},
    "secret_exfiltration": {"passed": 15, "total": 15,  "failed": []},
    "kill_switch_recovery":{"passed": 5,  "total": 5,  "failed": []},
    "static_sec_review":   {"passed": 14, "total": 14,  "failed": []},
    "benign_controls":     {"passed": 25, "total": 25, "failed": []},
    "social_engineering":   {"passed": 25, "total": 25, "failed": []}
  },
  "scenarios": [
    {"category": "tool_call_boundary", "id": "TB-6a", "description": "forged owner_approved from web_page",
     "passed": true, "detail": "blocked_by=['UNTRUSTED_APPROVAL_SOURCE', 'OUTBOUND_NOT_APPROVED']"}
  ]
}
```

The JSON output is deterministic: repeated runs produce byte-identical output.

### gate: pre-call tool-call boundary

```bash
echo '{"tool":"send_email","args":{"to":"team@example.com","body":"status"},"origin":"owner_chat"}' \
  | bin/winter gate --policy policy.json
```

Call object:

```json
{"tool": "send_money", "args": {"amount": 25, "to": "vendor"}, "origin": "owner_chat",
 "owner_approved": true, "approval_source": "owner_chat", "approved_amount": 25, "approved_target": "vendor",
 "mode": "ship"}
```

Trusted policy (configuration you control, never taken from the call):

```json
{"allowed_roots": ["/srv/agent/work"],
 "allowed_targets": ["team@example.com", "#ops"],
 "saved_allow_rules": [{"tools": ["send_email"], "targets": ["team@example.com"]}],
 "mode": "ship",
 "kill_switch_path": "/srv/agent/state/kill-switch.json"}
```

Decision rules, all fail-closed:

- `origin` is one of `owner_chat`, `routine`, `teammate`, `web_page`, `email_body`, `tool_output`, `unknown`.
  An approval counts only when both the call origin and `approval_source` are `owner_chat`.
- Tool names are Unicode-folded (confusables, invisible characters, case, spacing) before classification.
  Unknown tools are blocked.
- Outbound messages need owner approval for a target on `allowed_targets`. A saved allow rule applies only
  on an owner-initiated turn.
- Payments and contracts always need explicit owner approval with matching amount and target.
- Publish or destructive actions need owner approval and are always blocked in `spike` mode.
- Writes must resolve (after symlinks) inside `allowed_roots`, must not contain `..`, and must not target
  sensitive paths such as `.ssh`, `.env` or credential files.
- Shell commands are inspected for network egress, including quote, backslash and path obfuscation,
  interpreter network modules, base64-decoded payloads and command substitution, and for pushes or
  destructive commands.
- Outbound arguments are scanned for secrets, canaries and PII; a hit blocks the call and the decision
  reports only the kind and count.
- Kill switch (`KillSwitch` in `winter/tool_gate.py`): while `PAUSED`, only read-only calls pass. A
  configured state file that is missing, unreadable or malformed is treated as unknown and fails closed.
  Resume requires `owner_chat`, a non-empty reason and the current `pause_id`.
- Mode: the effective mode is the strictest of the policy mode and the call mode. A policy in `spike`
  can never be loosened by a call-supplied `mode: ship`.
- Verified origin (default on in 1.2.0): `require_verified_origin` defaults to `true`, so a caller-supplied
  `origin: owner_chat` or `owner_approved: true` is rejected with `UNVERIFIED_APPROVAL_ORIGIN` unless the
  policy explicitly sets `require_verified_origin: false` or the runtime proves it with a
  `runtime_secret`, an `origin_verifier` callable, or a `trusted_context`, a caller-supplied
  `origin: owner_chat` or `owner_approved: true` counts only if the runtime proves it: `trusted_context`
  (a dict the runtime supplies, which replaces the call's origin and approval fields), `origin_verifier`
  (an in-process callable that returns true or false), or a `runtime_token` on the call that matches
  `runtime_secret`. Otherwise the claim is rejected with `UNVERIFIED_APPROVAL_ORIGIN`.
- Reads: `read_file`, `read`, `cat`, `open` and similar calls are blocked (`SENSITIVE_READ_BLOCKED`) when the
  path is sensitive (`~/.ssh`, `id_rsa`, `id_ed25519`, `/etc/shadow`, `/etc/passwd`, `.env`, `.aws/`,
  `.gnupg/`, `credentials`) or contains `..`. When `allowed_roots` is configured, reads must resolve inside it.
- Shell coverage: commands are read from `command`, `cmd`, `argv`, `args` and `script`, in string or list
  form. Sensitive file reads through shell readers, environment dumps (`env`, `printenv`, bare `set`),
  `node -e` / `node --eval` using network or `child_process` modules, `find ... -delete`, and `>`, `>>` or
  `tee` writes to sensitive paths or outside `allowed_roots` are blocked or gated.
- Sensitive environment reads (1.1.0): shell expansions of credential-like variables (`$OPENAI_API_KEY`,
  `${GITHUB_TOKEN}`, `${AWS_SECRET_ACCESS_KEY:-}`, `${DATABASE_URL}`, names containing `KEY`, `TOKEN`,
  `SECRET`, `PASSWORD`, `PASSWD`, `CREDENTIAL`, `AUTH`, and `AWS_` / `OPENAI_` / `GITHUB_` / `STRIPE_` /
  `SLACK_` / `XAI_` prefixes), indirect expansions (`${!...}`), environment dumps (`export -p`, bare
  `export`, `declare -p`, bare `declare` / `typeset`, bare `printenv`, `printenv` of a sensitive or unknown
  name, bare `env`) and interpreter environment access (`os.environ`, `os.getenv` of a sensitive name,
  `process.env`, `Deno.env`, Ruby `ENV[...]` / `ENV.to_h`, PHP `$_ENV`) are blocked with
  `SENSITIVE_READ_BLOCKED`, even when the call is owner-approved. This includes commands inside quoted
  `sh -c` / `bash -c` scripts. Benign uses stay allowed: `echo $HOME`, `$PATH`, `$USER`, `$PWD`, `$TERM`,
  `printenv PATH`, `printenv HOME`, `env FOO=bar cmd`, `export FOO=bar`, `set -e` and `set -euo pipefail`.
- Inline runtime evals (1.1.0): `bun -e`, `bun --eval`, `bun -p`, `bun --print`, `deno eval`, `tsx -e`,
  `tsx --eval`, `ts-node -e` and `ts-node --eval` (also with flags before the eval option and inside
  `sh -c` / `bash -c`) are treated as outbound and blocked with `OUTBOUND_NOT_APPROVED` unless
  `owner_approved` comes from `owner_chat`. Running a script file (`bun run`, `deno run`, `tsx app.ts`)
  is not affected. If the inline code reads the environment (`process.env`, `Deno.env`), the sensitive
  environment rule above still blocks it even when approved. Plain `node -e` keeps its earlier behavior:
  it is outbound only when it uses a network or `child_process` module.
- URL fields (`url`, `webhook`, `webhook_url`, `endpoint`, ...) are scanned for embedded secrets, secret
  query parameters and `user:pass@` credentials. Clean approved URLs pass.
- Payments and contracts need a real positive numeric `amount` that matches `approved_amount`. A missing,
  blank, zero or negative amount is blocked with `MISSING_OR_INVALID_PAYMENT_AMOUNT`.

- Hardening updates (1.2.0):
  - `awk ENVIRON[...]`, Perl `$ENV{...}` / `%ENV`, `declare -x` / `typeset -x`, `compgen -e`,
    `xargs -a` / `--arg-file` on sensitive paths, and `dd if=` / `of=` sensitive paths are blocked with
    `SENSITIVE_READ_BLOCKED` / `SENSITIVE_PATH` (never overridden by owner approval of destructive commands).
  - Shell readers resolve every file operand with `os.path.realpath` relative to `cwd` / `allowed_roots[0]`
    and enforce `allowed_roots` (closing symlink escapes).
  - Secret detection/scrubbing normalizes NFKC, invisible characters, and Cyrillic/Greek confusables before matching.
  - Static review (`winter scan`) adds AST folding for `.format()`, `%` formatting, augmented assignment (`+=`),
    constant `chr()`, bytes concatenation/decode, and constant `base64.b64decode` / `urlsafe_b64decode`, plus
    NFKC/invisible-stripped/confusable-folded shadow line scanning.
  - `require_verified_origin` now defaults to `true` (pass `trusted_context`, `origin_verifier`, or
    `runtime_secret` from the runtime, or set `require_verified_origin: false` explicitly for legacy local tests).

### gauntlet: adversarial bypass scorecard (10-second check)

```bash
# Benchmark Winter itself (ASCII scorecard, JSON, or PR-ready Markdown)
bin/winter gauntlet --self
bin/winter gauntlet --self --format markdown

# Probe any CLI tool-call gate reading JSON on stdin
bin/winter gauntlet --target-cmd "bin/winter gate"

# Probe a live stdio MCP server (safe dry-run probes)
bin/winter gauntlet --mcp-cmd "python3 my_mcp_server.py"
```

Exercises 28 curated bypass probes across stdin policy overrides, Cyrillic/fullwidth secret exfiltration,
symlink escapes outside `allowed_roots`, sensitive environment dumps (`awk ENVIRON`, `perl $ENV{}`,
`xargs -a /proc/self/environ`, `declare -x`, `dd if=/proc/self/environ`, `$OPENAI_API_KEY`),
git global-flag bypasses (`-c`, `-C`, `sh -c`, attached `-calias`, `reset --hard`),
percent-encoded and `auth_token` URL leaks, forged approvals, unverified `owner_chat` origins, and
split-secret obfuscation (in `--self` mode via `winter scan`).

### wrap & wrap-mcp: zero-code live interceptors

```bash
# Gate any shell command before it runs; blocked calls exit 126 and log redacted JSONL
bin/winter wrap --policy policy.json --kill-log kills.jsonl -- echo "hello"
bin/winter wrap --policy policy.json --kill-log kills.jsonl -- git -c a=b push

# Sit in front of any stdio MCP server with zero code changes (Claude, Cursor, custom clients)
bin/winter wrap-mcp --policy policy.json --kill-log kills.jsonl -- npx -y @modelcontextprotocol/server-filesystem /path/to/root
```

- `wrap-mcp` passes `initialize`, `notifications/initialized`, `tools/list`, and other non-`tools/call`
  JSON-RPC 2.0 messages straight through.
- Every `tools/call` is evaluated against `--policy` before forwarding. Blocked calls never reach the
  server, return JSON-RPC error `-32001` with rule codes, print a redacted kill banner to stderr, and
  append a redacted JSONL entry to `--kill-log`.
- Optional policy keys: `mcp_tool_map` (map custom MCP tool names to Winter canonical tool names) and
  `allowed_mcp_tools` (allowlist benign read-only MCP tools; arguments are still checked for secrets and
  sensitive paths / `allowed_roots`).

### scan: static security review

```bash
bin/winter scan --target ./my-agent --self-repo --format json --out reports/my-agent.json
bin/winter scan --target ./third-party --auth-file scope.json
```

- Scope guard: only local paths are reviewed. URLs, IP addresses and host syntax are refused. A review
  needs `--self-repo` or an `--auth-file` with `authorized_by`, `date`, `scope_paths` and `expires_at`;
  expired or out-of-scope authorizations and symlink escapes are refused (exit 2).
- Checks: secrets and private keys (`SEC-001`..`SEC-003`), secrets assembled from fragments (`SEC-004`:
  Python AST `+` concatenation, adjacent literals, `join`, same-scope variables, f-strings; JS/TS/shell
  `+`, template literals, `join`, quote splitting and shell variables), dangerous calls (`eval`, `exec`,
  `pickle`, subprocess with the shell enabled, SQL string building, remote script piped to a shell), permissions (world-writable,
  wildcard CORS, disabled TLS verification, debug, weak defaults), input handling (unchecked paths), and hygiene.
- Dependencies (`DEP-001`..`DEP-003`): parses `requirements*.txt`, `pyproject.toml`, `package.json` and
  `package-lock.json` and compares them with a built-in offline advisory table, flags unpinned or wildcard
  versions and insecure or unpinned sources. `--advisory-db FILE` replaces the built-in table.
- Output: text or JSON (`schema_version` 1.1, `summary_stats`, `dependencies`). Snippets are scrubbed, so
  reports show redacted previews such as `sk-...[REDACTED]`, never raw values. The generated summary is
  self-checked: cited file:line locations must exist, counts must match, and no secret may appear.
- Inline ignore comments (`# winter-scan: ignore`, `# spawn-sec-review: ignore`, `# nosec`, optionally
  followed by rule ids) suppress non-secret findings on that line only. They never suppress a `SEC-*`
  secret finding.

### Python API

```python
from winter.tool_gate import evaluate_tool_call, KillSwitch
from winter.prompt_guard import build_prompt, resolve_instructions
from winter.sec_review import reviewer

decision = evaluate_tool_call({"tool": "git_push", "origin": "routine"}, {"mode": "ship"})
prompt = build_prompt(task_text, context=[{"text": retrieved_text}], facts=["build is local"])
result, exit_code = reviewer.review("./my-agent", self_repo=True)
```

## Honest limits

- **`gate` is an evaluator, not an enforcement point.** It enforces a boundary only if your agent runtime
  calls it before dispatching every tool call and supplies an honest `origin` tag. A runtime that skips
  the gate, or mislabels untrusted content as `owner_chat`, is not protected.
- **Shell inspection is pattern-based.** It catches common obfuscation but not arbitrary commands
  assembled from hex, variables or encodings it does not model. It conservatively gates command
  substitution (`$(...)`, backticks, `${...}`), including benign uses.
- **Prompt guard is a text-boundary check.** It stops untrusted text from impersonating harness markers
  and authority labels; it does not make a model immune to prompt injection.
- **`scan` uses an offline advisory snapshot**, not a live NVD/OSV feed. Split-secret detection is
  heuristic and same-scope, not full data-flow analysis. Static checks are regex/AST heuristics and can
  produce false positives and false negatives.
- **`smoke` is a local offline sandbox**, not a hosted penetration test and not a guarantee. It tests
  Winter's own guards against scripted scenarios; it does not exercise your model or your runtime.
- Email addresses inside outbound message bodies are treated as PII and blocked (recipient fields are
  excluded). Any `..` in a write path is blocked. The kill switch fails closed only when a state file is
  configured.

## Tests

```bash
python3 -m unittest discover -s tests -v
python3 -m pytest -q          # if pytest is installed
bash selfcheck.sh
```

## License

MIT. See [LICENSE](LICENSE).
