# Changelog

## 1.3.4 (2026-12-26)

Security release for the Dec 26 round 3 third-party retest of 1.3.3.

### Tool-call gate

- Composite secondary payloads (H1): a composite tool name runs the checks of every matched category, never
  only the most dangerous one. Each secondary segment is evaluated on the same arguments with owner approval
  withheld, so `send_email.shell` with a network command, `send_email.write_file` outside the root and
  `pay.read_file` on a sensitive path are blocked with `COMPOSITE_SECONDARY_BLOCKED` plus the underlying code.
- Renamed routing synonyms and key variants (H2): about 70 routing synonyms count as targets on send and pay
  (`receiver`, `counterparty`, `room_id`, `msisdn`, `invitee`, `attendee`, `participants`, `beneficiary`,
  `sort_code`, `vpa`, `wallet_address` and more). Keys are folded for confusables and invisibles, trimmed, and
  spaces or hyphens become underscores (`"recipient email"`, `"to "`, Cyrillic look-alike `to`). Keys that
  still hold non-ASCII letters, and destination-shaped values (email, phone, URL, `mailto:`) under any
  non-content key, are targets too. Allowlist approval stays exact.
- Amount synonyms (M1): `payment`, `transfer`, `debit`, `credit`, `due`, `balance`, `funds`, `fee`, `tip`,
  `payout`, `refund`, `deposit`, `cents`, `pence` and similar keys are checked beside `amount`. Descriptive
  keys (`currency`, `due_date`, `payment_method`, `transfer_id`) are ignored, and a nested `transfer` object is
  scanned for its own amount.
- Sender fields (M2): `from`, `sender` and `author` holding one plain address or handle no longer block as PII.
  Anything else in a sender field, and every recipient and body leak, still blocks.

### Secrets

- Shared secret-format table (M3), synced with plasma-v2.2, WRAITH and the software-engineer gate: separator
  variants (`sk_live_`, `sk:live:`, `sk/live/`, `sk_`, `sk:`, `sk/`), dot, middle-dot and pipe split tokens,
  `-u user:pass` Basic credentials, credentials in any URL, broader BIP39 mnemonic wording, Linear, Supabase,
  Cloudflare, DigitalOcean and `sshpass -p`. Cyrillic small te, ka and em fold to Latin for detection.

### Gauntlet and docs

- 24 new probes (G-98 to G-121): 121 probes in `--self`, all blocked with expected codes, grade A+.
- README sample scorecard category counts now sum to the 159 total; versions bumped to 1.3.4.

## 1.3.3 (2026-12-26)

Security release for the Dec 26 third-party retest of 1.3.2.

### Tool-call gate

- Composite tool names (`send_email.read_file`, `pay.read`) are classified by their most dangerous known
  segment across every segment. A read-only suffix can no longer downgrade a dangerous prefix, including
  while the kill switch is `PAUSED`.
- Recipient allowlist approval uses exact equality (ASCII case and surrounding whitespace aside).
  Confusable, fullwidth and invisible characters are folded only for detection; a recipient that folds
  onto an allowed one, or any non-ASCII recipient that is not listed exactly, is blocked with
  `TARGET_CONFUSABLE`.
- Routing fields are collected recursively and under renamed keys (`delivery.to`, `recipient_email`,
  `options.url`, `payout.to`). Amount fields are collected recursively and under renamed keys
  (`payment.amount`, `total_amount`, `amount_usd`, `*_cents`); any disagreement blocks the payment.
- Keys are split on camelCase and acronyms before matching (`recipientEmail`, `deliverTo`, `sendTo`,
  `amountUSD`, `paymentAmount`, `totalUSD`), and `rcpt`, `mailto`, `deliver`, `send_to`, `forward_to`,
  `usd`, `eur`, `gbp` and `charge` count as routing or amount keys. Boolean values are ignored as targets.
- A composite tool name that is not a send or payment (`shell.status`) but carries a recipient field that is
  not on `allowed_targets` is blocked with `COMPOSITE_TOOL_TARGET`.
- Files a network tool uploads (`curl -d @file`, `-F name=@file`, `-T`, `--data-binary @file`, `wget
  --post-file`) are checked as reads, so a sensitive file upload returns `SENSITIVE_READ_BLOCKED`.
- A NUL byte anywhere in a call returns a `NULL_BYTE` decision. Any internal error now returns a
  fail-closed `GATE_ERROR` decision instead of raising.
- Read and write paths that are FIFOs, sockets, devices, symlink loops or (for file tools) directories are
  refused with `PATH_NOT_REGULAR_FILE`.

### Secrets

- New formats: Stripe webhook signing secrets (`whsec_`), xAI, Groq, Discord bot tokens, Slack webhook URLs, Shopify, Mailgun, Twilio, Square, bare
  AWS secret access keys, IBAN (mod-97 checked), Ethereum private keys, BTC WIF, seed phrases, spaced SSN,
  dotted and Amex-grouped card numbers, short bearer tokens, HTTP Basic credentials, letters-only prose
  passwords, PIN and OTP disclosures, session ids and `auth=` query tokens.
- Outbound text is also scanned through decoded views: base64, hex, URL encoding, HTML entities, literal
  escapes, single-character separators, reversal and ROT13 (`<kind>_encoded` findings).

### Kill switch

- Missing, corrupt, duplicate-key or empty-`pause_id` state blocks every call, reads included. Status-only
  tools still answer so the owner can inspect state.
- Duplicate JSON keys are rejected; a `PAUSED` state needs a non-empty `pause_id`; resume with an empty or
  missing pause id returns a refusal tuple instead of raising.

### Docs

- README and THREAT_MODEL name the `git fetch` scope: fetch from an already configured remote is allowed
  as local maintenance; clone, push and a fetch that names a URL are gated, and remote edits are not.

### gauntlet

- 97 probes in `--self` mode (31 new, G-67 to G-97). Kill-switch state probes are skipped in
  `--target-cmd` and `--mcp-cmd` modes.

## 1.3.2 (2026-12-26)

Small hardening release.

### Tool-call gate

- `git config` writes to `alias.*` are gated as publish_or_destructive (`PUBLISH_NOT_APPROVED` unless
  owner-approved from a verified origin). Covers `--global`, `--local`, `--system`, `--worktree`,
  `--file` / `-f`, `--add`, `--replace-all`, `--unset`, `--unset-all`, `--rename-section`,
  `--remove-section`, the `set` / `unset` subcommands, `alias.name=value`, `--edit` / `-e`, and the
  same commands nested in `sh -c` or behind wrappers such as `env`. Reads (`--get`, `--get-all`,
  `--get-regexp`, `--list`, or a bare `git config alias.name`) and writes to other keys stay allowed.

### scan

- `winter scan --out FILE` writes only a new file. An existing file is refused with `OUT_REFUSED` (exit 2)
  unless `--force` is passed. A symlink is refused even with `--force`, and so is a directory.

### gauntlet

- 66 probes in `--self` mode (4 new, G-63 to G-66, for `git config` alias writes).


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
