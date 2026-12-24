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
| [team-roster](team-roster/SKILL.md) | Who owns what on a multi-bot team, plus routing and approval rules that cut wasted usage. |
| [SPAWN\|plasma](plasma/SKILL.md) | Lean-token, high-quality working rules for any agent and new bot, plus the harness rules they run on: scoping, briefing helpers, verification, honesty, safety gates, and running the harness lean. |

Note: `SPAWN|plasma` (`plasma`) includes the rules formerly published as `SPAWN|harness` (`harness`) and `core-principles`.

## SPAWN|plasma

[plasma/](plasma/) is SPAWN|plasma, the v2.1.2 harness: deterministic runtime hooks (`route`, `scrub`, `stop`, `verify`), the slim core skill, and 112 unit tests. Setup, commands, and configuration are in [plasma/README.md](plasma/README.md).

## Bots

[bots/](bots/) holds five single-skill bots. Each bot is one standalone `SKILL.md` with a first-run introduction for a new owner. See [bots/README.md](bots/README.md).

## Install

Copy the folder's `SKILL.md` into your agent's skills directory, then fill in any placeholders. Or clone the repository:

```bash
git clone https://github.com/SPAWN-agentic/spawn-agentic
```

## Work with us

[@SpawnAgentic](https://x.com/SpawnAgentic)

## License

MIT
