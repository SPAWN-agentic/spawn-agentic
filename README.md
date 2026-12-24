<p align="center"><img src="assets/spawn-agentic-banner.jpg" alt="SPAWN | agentic" width="720"></p>

```text
┌────────────────────────┐
│ STATUS   SKILLS LOADED │
└────────────────────────┘
C:\SPAWN>
```

Open-source skills from SPAWN|agentic, which designs and sets up custom AI agent teams.

## Skills

| Skill | What it does |
|---|---|
| [team-roster](bots/team-roster/SKILL.md) | Who owns what on a multi-bot team, plus routing and approval rules that cut wasted usage. |
| [iterative-calibration](bots/iterative-calibration/SKILL.md) | Scores a work product against a fixed rubric over a few passes, logs each change, and stops when the stop rule fires. |
| [SPAWN\|plasma](spawn-harnesses/plasma/SKILL.md) | Lean-token, high-quality working rules for any agent and new bot, plus the harness rules they run on: scoping, briefing helpers, verification, honesty, safety gates, and running the harness lean. |

Note: `SPAWN|plasma` (`spawn-harnesses/plasma`) includes the rules formerly published as `SPAWN|harness` (`harness`) and `core-principles`.

## SPAWN harnesses

[spawn-harnesses/](spawn-harnesses/) holds the harness packages.

| Package | Version | What it is |
|---|---|---|
| [plasma](spawn-harnesses/plasma/) | v2.1.2 | SPAWN\|plasma v2.1.2 harness: deterministic runtime hooks (`route`, `scrub`, `stop`, `verify`), the slim core skill, and 112 unit tests. Setup, commands, and configuration are in [spawn-harnesses/plasma/README.md](spawn-harnesses/plasma/README.md). |
| [plasma-v2.2](spawn-harnesses/plasma-v2.2/) | v2.2 | Newer SPAWN\|plasma harness: `plasma_core`, the Complexity Gate, and `spawn-sec-review`. Setup and self-check are in [spawn-harnesses/plasma-v2.2/README.md](spawn-harnesses/plasma-v2.2/README.md). |
| [spawn-chat](spawn-harnesses/spawn-chat/) | | Standalone conversational harness for general or weaker chat models. See [spawn-harnesses/spawn-chat/README.md](spawn-harnesses/spawn-chat/README.md). |
| [spawn-lite](spawn-harnesses/spawn-lite/) | | Standalone ultra-light harness around a small or weak model. See [spawn-harnesses/spawn-lite/README.md](spawn-harnesses/spawn-lite/README.md). |

## Bots

[bots/](bots/) holds the single-skill bots, [iterative-calibration](bots/iterative-calibration/SKILL.md), and [team-roster](bots/team-roster/SKILL.md). Each operational bot includes a first-run introduction for a new owner. `lead-capture` and `spreadsheet-cleanup` also keep a script in `scripts/`. See [bots/README.md](bots/README.md).

| Bot | What it does |
|---|---|
| [lead-capture](bots/lead-capture/SKILL.md) | Adds new leads to a CRM copy and flags conflicts, duplicates and missing emails. |
| [spreadsheet-cleanup](bots/spreadsheet-cleanup/SKILL.md) | Matches rows between two sheets and writes a new file with a Review sheet. |
| [inbox-triage](bots/inbox-triage/SKILL.md) | Labels incoming email and drafts replies for a person to approve. |
| [invoice-chasing](bots/invoice-chasing/SKILL.md) | Finds overdue invoices and drafts payment reminders for the owner to approve. |
| [meeting-notes](bots/meeting-notes/SKILL.md) | Turns transcripts into summaries, decisions and action items. |
| [faq-chatbot](bots/faq-chatbot/SKILL.md) | Answers website questions from a supplied FAQ and hands real enquiries to staff. |
| [booking-reminders](bots/booking-reminders/SKILL.md) | Offers open slots, drafts bookings, and queues reminders for opted-in clients. |
| [weekly-kpi-report](bots/weekly-kpi-report/SKILL.md) | Drafts one weekly numbers report and holds it for owner approval. |

## Install

Copy the folder, including `SKILL.md` and any `scripts/` files, into your agent's skills directory, then fill in any placeholders. Or clone the repository:

```bash
git clone https://github.com/SPAWN-agentic/spawn-agentic
```

## Work with us

[@SpawnAgentic](https://x.com/SpawnAgentic)

## License

MIT
