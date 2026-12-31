# ATLAS Offline Operations Manual

ATLAS is a personal, offline-first local agent designed to run from a portable USB stick or native laptop directory with zero external cloud dependency.

## Capability Tiers (Honest Boundaries)
- **Tier A (Full Offline):** Local conversation, library lookup via SQLite FTS5, coding assistance, deterministic security checks (secret scan, AST code gate, shell policy gate), personal memory recall, and file work inside `workspace/`.
- **Tier B (Bounded Offline):** Boilerplate code generation via the sequential 0.5B sub-agent (never loaded alongside the 1.5B main model), local document drafting, and offline planning without live calendar or inbox sync.
- **Tier C (Unavailable Offline):** Live web browsing, sending emails or chat messages, social posting, live market prices, news, or cloud API calls. ATLAS states these limits plainly and never fabricates live external data.

## Workspace Containment & Approvals
- All autonomous writes are strictly contained inside `workspace/`.
- Symlinks escaping `workspace/`, null bytes, and parent-directory traversal (`..`) are blocked.
- Any write outside `workspace/` is fail-closed by default and requires an explicit single-use approval bound to the exact resolved target path.

## Curated Library & Checked Addendum Inbox
- Shelves are organized into `reference`, `theory`, `local`, `craft`, and `plain`.
- Drop new `.md` or `.txt` addendums into `library/inbox/` (optionally with a sibling `.meta.json` file).
- Run `atlas ingest` to validate symlinks, scan for secrets, record provenance in the hash-chained ingest ledger, and index into `library/index.sqlite`.

## Human-Readable Memory & Audit Ledger
- Personal memory lives in plain Markdown files under `memory/` (`profile.md`, `notes.md`, `sessions/`) and is secret-scrubbed on save.
- Every sensitive action is appended to `memory/audit.jsonl` with a SHA-256 hash chain and an HMAC-authenticated `.anchor` head file verified via `atlas audit verify`.
