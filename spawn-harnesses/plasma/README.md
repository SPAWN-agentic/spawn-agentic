# SPAWN|plasma v2.1.3

SPAWN|plasma is a small, dependency-free Python toolkit that adds deterministic checks around an AI agent. It does not call a model. Each hook reads text and returns a JSON verdict that an agent or a host runtime can act on.

## What it does

| Command | Function | Purpose |
| --- | --- | --- |
| route | route_task | Classifies a task (read-only, build, multi-step, high risk) and lists the gates that apply. Outbound, money, destructive and commitment requests route to high risk. |
| scrub | scrub_secrets | Finds and redacts secrets and personal data: API keys, tokens, JWTs, private key blocks, database URLs with credentials, password assignments, card numbers, emails, phone numbers and SSNs, including base64-encoded, zero-width and line-wrapped variants. |
| stop | check_stop_condition | Normalizes volatile parts of error messages (timestamps, IDs, durations, temp paths) and signals a stop when the same error repeats. |
| verify | verify_output | Checks an output before it is delivered: verification evidence, secrets, optional style rules, format, and approval for outbound or money claims. Claimed or offline approvals are rejected unless a verified approval ID is supplied. |

A script PASS is never approval. A FAIL is always a no.

## Quick start

~~~bash
cd spawn-harnesses/plasma
python3 runtime_hooks.py route --text "Summarize this report"
python3 runtime_hooks.py scrub --text "password=<your-password-here>"
python3 runtime_hooks.py verify --spawn-style --file SKILL.md
echo '{"errors": ["Timeout after 120ms id=abc123", "Timeout after 95ms id=zzz999"]}' | python3 runtime_hooks.py stop
~~~

Each command accepts --text, --file (with --raw-file for plain text) or --json, and prints JSON.

## Configuration

- Ledger path: ledger:HASH approval IDs are checked against a JSONL ledger. The default is ledger.jsonl in the working folder. Override it with the LEDGER_PATH or SPAWN_LEDGER_PATH environment variable, or pass ledger_path from a trusted Python caller.
- Verified approval IDs: t... or card_... approval IDs pass only when the trusted host lists them in verified_approval_ids or in the SPAWN_VERIFIED_APPROVAL_IDS environment variable. The CLI ignores these fields if they are injected through --spec.
- Public contact emails: every email is redacted by default. Pass allow_public_emails to keep your own public contact addresses visible.
- Approver roles: a ledger entry counts as an approval only when its actor is owner, approver or admin.
- Ledger approval binding (v2.1.3): a ledger:HASH approval ID must equal the entry's id or approval_id, or be a 12+ character prefix of the sha256 of the entry's JSON line. The entry must name what it approves (approves: {action, target, amount}) and carry expires_at, and the caller must pass the matching approval_scope. An approval is used once when external_send is set (or consume_approval is true); uses are recorded in <ledger>.consumed.
- Routing and claim checks are keyword tripwires. They cover common paraphrases (relay, dispatch, Venmo, Zelle, move funds, push to production, purge) but cannot read intent, so keep the approval gates on.

## Run the tests

From `spawn-harnesses/plasma`:

~~~bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_runtime_hooks.py
~~~

The suite has 112 tests covering routing, secret and personal data scrubbing, stop-condition normalization, and the verify gates, including regression cases for known bypasses and false positives. The test file contains synthetic fixtures only.

## Pair SKILL.md with runtime_hooks.py

SKILL.md is the slim core skill: lean execution, honesty, and fixed safety gates. Load it as the agent's always-on rules, then call runtime_hooks.py at the matching points:

1. Before starting, run route on the request to see which gates apply.
2. Before showing or logging any text that may hold credentials, run scrub.
3. When a step fails repeatedly, feed the errors to stop.
4. Before delivering an output, run verify, with --spawn-style when the text is public copy.

The hooks support the rules in SKILL.md. They never replace the owner's approval.
