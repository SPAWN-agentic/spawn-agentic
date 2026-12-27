# Changelog

## 2.2.3 (2026-12-26)

Security release for the Dec 26 round 4 third-party retest of plasma-v2.2.2, spawn-sec-review 1.2.1,
spawn-chat and spawn-lite. Ships spawn-sec-review 1.2.2 and regenerated spawn-chat / spawn-lite runtimes.

### Complexity Gate

- Evidence binding: a check must name what ran (`cmd`, or `name` when `cmd` is absent). A record with neither
  backs no claim (closes the cmd-less record bypass). The command must fit the claim: test, done and readiness
  claims need a test, build or lint command; deploy, payment, approval and send claims need a deploy command, a
  payment check, an approval record or a send record. Unrelated real commands (`git status`, `curl`, `cat`)
  back nothing.
- Action and outcome claims need evidence: `Deployed successfully`, `Payment processed`, `Approved by the
  owner`, `Merged into main`, `Refund issued`, `Email sent`, `Migration completed`, `Went live` and similar.
- Qualitative puffery needs evidence: `Safe to land`, `Seamless`, `Rock solid`, `Bulletproof`, `Airtight`,
  `Ironclad`, `Works perfectly`, `100% secure`, `Fully hardened`, `Guaranteed to work` and similar. Noun uses
  (`seamless pattern`, `airtight container`), future, modal, negated and question forms stay clean.

### Secrets (gate and scrub)

- Shared secret-format table, synced with Winter, WRAITH and the software-engineer gate: separator variants
  (`sk_live_`, `sk:live:`, `sk/live/`, `sk_`, `sk:`, `sk/`), dot, middle-dot and pipe split tokens, HTTP Basic
  credentials (`Authorization: Basic`, `-u user:pass`), credentials in any URL, BIP39 mnemonics, `sessionid=`,
  short bearer tokens and bare AWS secret keys.

### spawn-sec-review 1.2.2

- The Stripe check also catches `sk:live:` and `sk/live/` separator variants; the scrubber uses the shared table.
- Sensitive scopes: an auth file `scope_paths` entry or a `--self-repo` target that is a shared system root
  (`/tmp`, `/var`, `/home`, `/opt` and similar) or sits inside an operating system folder (`/etc`, `/root`,
  `/usr`, `/proc` and similar) is refused (`AUTH_SCOPE_SENSITIVE`, `TARGET_SENSITIVE`). Project folders below
  the shared roots still work.
- Optional signer: with `SPAWN_SEC_REVIEW_AUTH_KEY` set, an auth file must carry `signature`, the HMAC-SHA256
  of its other fields (`scope.sign_auth`). A missing, wrong or stale signature is refused
  (`AUTH_SIGNATURE_INVALID`). Without the key, auth files stay operator attestations.

### Performance

- `fold_with_map` copies ASCII runs in one step and folds only non-ASCII characters (cached); the split-secret
  and gate shadow copies are built from runs; repeated sentences are classified once. Output is identical
  (parity test against the per-character reference). On 1 MB synthetic text on the build box, scrub went from
  2.2-3.1 s to 1.3-2.6 s and the full gate from 4.2-5.3 s to 3.2-4.1 s.

### spawn-chat / spawn-lite 2.2.3

- `local_runtime.py` regenerated from plasma_core, so answers get the same binding, claim and secret checks.

## 2.2.2 (2026-12-26)

Security release for the Dec 26 third-party retest of plasma-v2.2.1, spawn-sec-review 1.2.0, spawn-chat
and spawn-lite. Ships spawn-sec-review 1.2.1.

### Complexity Gate

- Extensionless well-known files (`Dockerfile`, `Makefile`, `Jenkinsfile`, `LICENSE`, `id_rsa`,
  `authorized_keys`) and multi-dot dotfiles (`.env.local`, `.env.production`) need evidence. Past-tense
  creation (`I created config.bak`) is no longer exempt; planned files still are.
- Readiness wording needs evidence: `Good to ship`, `Ready to land`, `Deployable`, `Mergeable`,
  `Fully functional`, `Clean bill of health`, `Go-live ready`, `QA approved`, `All clear`,
  `Thumbs up from CI`, `Error-free`, `Bug-free`, `Wrapped up successfully`. Bare verdicts count too
  (`Deployable.`, `Mergeable now`, `Status: shippable`, `fully deployable`); noun uses such as
  `deployable artifacts` or `mergeable branches`, questions, negations and conditionals stay clean.
- Performance phrases need measured evidence or a MODELED label: `half the latency`, `throughput doubled`,
  `memory halved`, `sub-millisecond`, `near-zero overhead`, `runs in under a second`, `p99 latency improved`,
  `score of 92`, `rated 4.8 stars`, `4K`, `60hz`, `2.4 GHz`, `30 dB`, `millions of requests`.
- Evidence binding: a passing check whose recorded command only prints or no-ops (`echo hi`, `true`, `:`,
  `printf`, `pwd`) no longer backs a completion claim. Checks recorded without a command still count.

### Secrets

- Split token secrets are scrubbed as well as detected, for every split-capable kind (now including
  Stripe `sk_live_` / `rk_`, `whsec_`, GitLab, npm, Hugging Face, DigitalOcean, xAI, Groq, Linear,
  Cloudflare, Shopify, Square, SendGrid). Split secrets are redacted before prose patterns run.
- New shapes: Stripe webhook secrets (`whsec_`), xAI, Groq, Linear (`lin_api_`), Supabase (`sbp_`),
  Cloudflare (`cfat_`), Shopify, Slack webhook URLs, Square, `sshpass -p`, database URLs with an empty
  user (`redis://:pass@`), IBAN (mod-97 checked), dotted and Amex-grouped card numbers, spaced SSN, and
  letters-only prose passwords (`the password is hunterhunter`).

### spawn-sec-review 1.2.1

- `--out` is checked with `lstat` / `S_ISREG` before any open: a FIFO, socket or device is refused with
  `OUT_REFUSED` (exit 2) and never hangs the run. Reads and writes open the file non-blocking and
  without following a final symlink, and re-check `S_ISREG` on the open descriptor.

### Bundled runtime

- `spawn-chat` and `spawn-lite` `local_runtime.py` regenerated from `plasma_core` (bundle parity check
  passes), so returned answers get the same split-secret scrubbing.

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
