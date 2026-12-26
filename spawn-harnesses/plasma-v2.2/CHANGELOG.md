# Changelog

## 2.2.1 (2026-12-26)

Security release. Fixes the findings of a third-party security review of plasma-v2.2, spawn-sec-review,
spawn-chat and spawn-lite.

### Complexity Gate

- Generic path references (`.env`, `config.bak`, `secrets.local`, `/etc/passwd`) are checked by default
  (`generic_refs`, default on). Planned files (`I will create new_module.py`) are exempt in every branch.
- Readiness synonyms need evidence: `Everything is green`, `Ready to merge`, `No failures`, `0 failed`,
  `Tests are passing`, `Ship-ready`, `Regression-free`, `Status: green`, `Cleared for release`,
  `Safe to deploy`, `Mission accomplished` and similar.
- Benchmark claims need evidence for spelled-out units (`12 microseconds`, `1.2 gigabytes`, `15 percent`,
  `5000 requests per second`), `ops/sec`, `MB/s`, dollar amounts, cents, `1 million rows`, bare `2.5x`,
  scores (`87/100`, `87 out of 100`) and word multipliers (`twice as fast`).
- No false positives on conditionals (`If tests pass, merge it.`), imperatives (`Pass the salt.`),
  compound adjectives (`fixed-width`) and labels with a count or a time clause (`Callbacks completed: 42`).
- Duplicate lines ignore trailing punctuation; very short lines (`Yes.`) are never duplicates.
- `exit_code` given as a numeric string counts the same as an int.
- Docs state that any passing check backs every claim (evidence is matched to no particular claim).

### Secrets

- New shapes: Stripe, GitLab, npm, PyPI, Hugging Face, DigitalOcean, SendGrid, Twilio, Mailgun, Discord,
  Telegram, age, Ethereum and Bitcoin WIF private keys, Azure storage keys, database URLs with credentials,
  phone numbers, Luhn-valid card numbers, compound names (`aws_secret_access_key = ...`) and prose
  (`the password is ...`).

### Tool gate

- Sensitive environment names match whole name parts, so `$AUTHOR`, `$GITHUB_SHA` and `$AWS_REGION` pass
  while `$GITHUB_AUTH`, `$DB_PASSWORD` and `$SENTRY_DSN` are blocked.
- `require_verified_origin` defaults to true and request JSON may not carry a policy. Pass-2 bypass tests are
  kept; the benign cases run with origin verification relaxed.

### spawn-sec-review 1.2.0

- `--out` writes only a new file or an earlier report from this tool. Symlinks, directories, denied paths,
  paths inside the reviewed target and other existing files are refused (`OUT_REFUSED`).
- `--self-repo` refuses a symlinked target that points elsewhere and a filesystem root. Auth files whose
  `scope_paths` cover a filesystem or home root are refused. Docs describe both modes as attestations.

### spawn-chat and spawn-lite 2.2.1

- `local_runtime.py` is now generated from `plasma_core` (`tools/bundle_runtime.py`), so the standalone
  packages carry the same gate and scrubber. A test fails when the copy is out of date.
- One shared marker neutralizer catches homoglyph, fullwidth, zero-width, spaced-out and line-split
  markers, `SAFETY_GATE:`, `OWNER_RULE:`, `SYSTEM:`, chat-template role tags (`<|system|>`, `[INST]`,
  `<<SYS>>`) and leaves ordinary lowercase prose alone.
- spawn-chat: elevated levels need the trusted channel; a missing level raises `ValueError`; ids and topics
  with line breaks are refused and trace values are defanged; CJK text is counted one token per character;
  other-project history is dropped unless `allow_cross_project=True`.
- spawn-lite: an empty allowlist runs nothing; FACTS are scrubbed and neutralized; JSON output with
  unexpected keys is rejected.
