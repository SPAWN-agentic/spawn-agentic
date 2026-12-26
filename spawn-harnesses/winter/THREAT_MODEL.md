# Winter threat model

This document states what Winter defends against, what it assumes, and where its boundary ends.

## Assets

- Credentials and secrets reachable from the agent: environment variables, key files, tokens in files.
- The owner's outbound channels: email, chat, payments, publishing, git remotes.
- Files outside the agent's workspace (`allowed_roots`).
- The integrity of the harness prompt: its markers, rules and authority labels.

## Adversary

Untrusted text that reaches the agent: web pages, email bodies, tool output, retrieved documents, other
agents. The adversary can steer the model into proposing any tool call, with any arguments, any claimed
origin and any claimed approval. The adversary cannot edit the policy file, the runtime that calls Winter,
or the Winter code.

## Trust assumptions

1. The runtime calls `gate` (or runs the agent under `wrap` / `wrap-mcp`) before every tool call.
2. The runtime sets `origin` honestly, or proves owner origin with `trusted_context`, `origin_verifier` or
   `runtime_secret`. With `require_verified_origin` on (the default), an unproven owner claim is refused.
3. The policy file is written by the owner and stored where the agent cannot change it.
4. The kill-switch state file lives where the agent cannot write it.

If any assumption fails, Winter's decisions are advisory only.

## What Winter enforces

| Surface | Control |
|---|---|
| Outbound messages | Owner approval from a verified origin; every target field on the call must be allowed; call-level and argument targets must agree. |
| Payments and contracts | Explicit owner approval; exactly one positive amount that matches `approved_amount`; every target matches `approved_target`. |
| Shell | Static Bash model: normalization, segment parsing, wrapper stripping, recursive `sh -c` and `find -exec`, network tool and interpreter egress, sensitive reads and environment dumps, write-target extraction, dynamic command names and stdin-fed interpreters fail closed, local scripts need approval. |
| Files | Every path argument resolves (after symlinks) inside `allowed_roots` and avoids sensitive names. |
| Secrets | Outbound arguments are scanned for known key shapes, split secrets, canaries, card numbers and PII. Decisions never echo the value. |
| Prompt | Untrusted text cannot impersonate harness markers, role tags or authority labels; a missing source is untrusted. |
| MCP | Canonical method names; tools, resources, prompts, completion and logging are checked; unknown methods and malformed frames are refused; only the parsed frame is forwarded. |
| Kill switch | Paused state allows read-only calls only; missing or corrupt state fails closed; resume needs the owner and the current pause id; a file lock serializes processes. |
| Size | Calls above 256 KB are refused. |

## Known boundaries

These are outside what a static, offline gate can promise:

- **Runtime bypass.** A runtime that skips the gate, or labels untrusted content as owner input, is
  unprotected.
- **Static shell analysis.** Winter models Bash syntax. It cannot predict what a program does at run time,
  so an approved script or binary can still misbehave. Local scripts are gated for this reason.
- **Approved actions.** Once the owner approves an action from a verified origin, Winter checks the
  arguments (secrets, targets, amounts) and allows it. It does not judge whether the owner was wise.
- **Allowlisted MCP tools.** `allowed_mcp_tools` trusts the named tool. Winter still checks argument paths
  and secrets, but the server's own behavior is outside its view.
- **Secret shapes.** Detection covers common key formats and heuristics. A novel format with no
  recognizable prefix can pass.
- **Prompt guard.** It protects text boundaries. A model can still be persuaded by plain-language content.
- **Advisories.** `scan` uses an offline advisory snapshot and can be out of date.
- **Live MCP and external modes.** `gauntlet --mcp-cmd` and `--target-cmd` probe the command you supply.
  Their result depends on that target, and the probes are a curated sample.

## Reporting

See [SECURITY.md](SECURITY.md).
