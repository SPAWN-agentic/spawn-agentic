# Changelog

## 1.3.1 (2026-12-26)

Security release addressing the third-party security review of 1.3.0 and our internal audit.

### Tool-call gate

- New Bash-accurate shell analyzer (`winter/shell_guard.py`): line continuations, ANSI-C quoting, `$IFS`,
  empty substitutions, quote removal, segment parsing, wrapper stripping (including `env -S`, `su -c`,
  `script -c`), recursive `sh -c` and `find -exec`.
- Plain egress tools are outbound: `git clone` and URL fetches, package installs, DNS and ping tools,
  `openssl s_client`, Perl `LWP`, PHP URL reads, Python `importlib` with concatenated names.
- New codes: `SHELL_DYNAMIC_COMMAND`, `SHELL_STDIN_EXEC`, `OPAQUE_SCRIPT_UNAPPROVED`, `TARGET_MISMATCH`,
  `CALL_TOO_LARGE`.
- Write targets extracted for redirects and common file tools; globs, braces and simple variable
  assignments expanded before the sensitive-path check; a recursive world-writable `chmod` is destructive.
- All recipient and routing fields checked; call-level target override refused.
- Payment amount read from every amount field; lists, conflicting values and mismatched totals refused.
- Copy and move tools check the source path; nested MCP argument paths are checked.
- Kill switch serialized across processes with a file lock.
- New policy keys: `allow_local_scripts`, `allowed_scripts`, `allowed_mcp_resources`, `allowed_mcp_prompts`,
  `allow_mcp_prompts`, `allow_mcp_logging`, `allowed_mcp_methods`.

### Secrets and prompt guard

- New secret shapes: Stripe, GitLab, npm, PyPI, Hugging Face, SendGrid, Azure, Telegram, age, credential
  database URLs, compound password names, prose passwords, Luhn-valid card numbers.
- Prompt guard neutralizes `[SYSTEM]`, `<<SYS>>`, `### Instruction` headers and line-start role labels;
  "facts:" in ordinary prose is no longer flagged; a missing instruction source is untrusted.

### wrap-mcp

- Method names canonicalized; resources, prompts, completion and logging methods checked; unknown methods
  and malformed frames refused; only the parsed frame is forwarded; empty batch returns `-32600`.

### gauntlet

- 62 probes in `--self` mode (34 new). Results are BLOCKED, EXPOSED or ERROR, scored against expected
  rule codes. A+ requires zero exposures and zero errors; exit code 0 only when clean. A target that
  fails every probe by crashing now grades F.

### Docs

- README and SECURITY separate evaluation-only commands from the executing interceptors.
- Sample scorecard totals corrected (159 scenarios); duplicated verified-origin paragraph merged.
- Added `THREAT_MODEL.md` and this changelog.
