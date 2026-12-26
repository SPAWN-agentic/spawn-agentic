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
| [iterative-calibration](bots/iterative-calibration/SKILL.md) | Scores a work product against a fixed rubric over a few measured passes, logs each change, and stops on a hard rule. |
| [SPAWN\|plasma](spawn-harnesses/plasma/SKILL.md) | Lean-token, high-quality working rules for any agent and new bot, plus the harness rules they run on: scoping, briefing helpers, verification, honesty, safety gates, and running the harness lean. |

Note: `SPAWN|plasma` (`spawn-harnesses/plasma`) includes the rules formerly published as `SPAWN|harness` (`harness`) and `core-principles`.

## SPAWN harnesses

[spawn-harnesses/](spawn-harnesses/) holds the harness packages.

| Package | Version | What it is |
|---|---|---|
| [plasma](spawn-harnesses/plasma/) | v2.1.3 | SPAWN\|plasma v2.1.3 harness: deterministic runtime hooks (`route`, `scrub`, `stop`, `verify`), the slim core skill, and 119 unit tests. Setup, commands, and configuration are in [spawn-harnesses/plasma/README.md](spawn-harnesses/plasma/README.md). |
| [plasma-v2.2](spawn-harnesses/plasma-v2.2/) | v2.2.1 | Newer SPAWN\|plasma harness: `plasma_core`, the Complexity Gate, `spawn-sec-review`, and five Galaxy mechanics. Setup and self-check are in [spawn-harnesses/plasma-v2.2/README.md](spawn-harnesses/plasma-v2.2/README.md). |
| [spawn-chat](spawn-harnesses/spawn-chat/) | v2.2.1 | Standalone conversational harness for general or weaker chat models. See [spawn-harnesses/spawn-chat/README.md](spawn-harnesses/spawn-chat/README.md). |
| [spawn-lite](spawn-harnesses/spawn-lite/) | v2.2.1 | Standalone ultra-light harness around a small or weak model. See [spawn-harnesses/spawn-lite/README.md](spawn-harnesses/spawn-lite/README.md). |
| [winter](spawn-harnesses/winter/) | v1.3.1 | Standalone red-team smoke-test and security-review package for AI agents. Zero external network calls, deterministic smoke checks, and a static security scanner. MIT licensed. See [spawn-harnesses/winter/README.md](spawn-harnesses/winter/README.md). |

## Bots

[bots/](bots/) holds the single-skill bots, [team-roster](bots/team-roster/SKILL.md), and [iterative-calibration](bots/iterative-calibration/SKILL.md). Each operational bot has a first-run introduction for a new owner. `lead-capture` and `spreadsheet-cleanup` also keep a helper script in `scripts/`. See [bots/README.md](bots/README.md).

## Install

Copy the folder, including `SKILL.md` and any `scripts/` files, into your agent's skills directory, then fill in any placeholders.

The harness packages need only Python 3 (standard library). The helper scripts in `bots/lead-capture/scripts/` and `bots/spreadsheet-cleanup/scripts/` also need `pandas` and `openpyxl`:

```bash
python3 -m pip install pandas openpyxl
```

Or clone the repository:

```bash
git clone https://github.com/SPAWN-agentic/spawn-agentic
```

## Work with us

[@SpawnAgentic](https://x.com/SpawnAgentic)

## License

MIT
