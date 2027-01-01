<p align="center"><img src="assets/spawn-agentic-banner.jpg" alt="SPAWN | agentic" width="720"></p>

```text
┌────────────────────────┐
│ STATUS   SKILLS LOADED │
└────────────────────────┘
C:\SPAWN>
```

Open-source skills from SPAWN|agentic, which designs and sets up custom AI agent teams.

## Models

One-click setup: Windows, double-click `tools/get-models.bat`; Mac/Linux, `./tools/get-models.sh`. Files: [Models v1](https://github.com/SPAWN-agentic/spawn-agentic/releases/tag/models-v1).

Every SPAWN app here runs a small language model locally, no model ships in this repo, and you need at least a 0.5B model as the baseline.

| App | Baseline (required) | Optional upgrade | Where it goes |
|---|---|---|---|
| ATLAS | [Qwen2.5-Coder-0.5B-Instruct](https://huggingface.co/Qwen/Qwen2.5-Coder-0.5B-Instruct-GGUF) GGUF, Q4_0 preferred, Q4_K_M also works | [Qwen2.5-1.5B-Instruct](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF) GGUF | `atlas/brain/models/` |
| WRAITH (Python) | [Qwen2.5-0.5B-Instruct](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF) GGUF, Q4_K_M. The installer can download it and verify its SHA-256. | [Qwen2.5-1.5B-Instruct](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF) GGUF | `<data dir>/ai/models/` |
| WRAITH (Rust) | Qwen2.5-0.5B-Instruct GGUF, the same 0.5B Instruct baseline |  | `%USERPROFILE%\.wraith\ai\models\` |

Qwen2.5 models are released under Apache 2.0 by the Qwen team, and each app's README has full setup.

## Skills

| Skill | What it does |
|---|---|
| [team-roster](bots/team-roster/SKILL.md) | Who owns what on a multi-bot team, plus routing and approval rules that cut wasted usage. |
| [iterative-calibration](bots/iterative-calibration/SKILL.md) | Scores a work product against a fixed rubric over a few measured passes, logs each change, and stops on a hard rule. |

## SPAWN harnesses

[spawn-harnesses/](spawn-harnesses/) holds the harness packages. [plasma-v2.2](spawn-harnesses/plasma-v2.2/) is the single public SPAWN\|plasma harness; the older v2.1 package is retired.

| Package | Version | What it is |
|---|---|---|
| [plasma-v2.2](spawn-harnesses/plasma-v2.2/) | v2.2.3 | The SPAWN\|plasma harness: `plasma_core`, the Complexity Gate, `spawn-sec-review` 1.2.2, and five Galaxy mechanics. Setup and self-check are in [spawn-harnesses/plasma-v2.2/README.md](spawn-harnesses/plasma-v2.2/README.md). |
| [spawn-chat](spawn-harnesses/spawn-chat/) | v2.2.3 | Standalone conversational harness for general or weaker chat models. See [spawn-harnesses/spawn-chat/README.md](spawn-harnesses/spawn-chat/README.md). |
| [spawn-lite](spawn-harnesses/spawn-lite/) | v2.2.3 | Standalone ultra-light harness around a small or weak model. See [spawn-harnesses/spawn-lite/README.md](spawn-harnesses/spawn-lite/README.md). |
| [winter](spawn-harnesses/winter/) | v1.3.4 | Standalone red-team smoke-test and security-review package for AI agents. Zero external network calls, deterministic smoke checks, and a static security scanner. MIT licensed. See [spawn-harnesses/winter/README.md](spawn-harnesses/winter/README.md). |

## WRAITH

[wraith/](wraith/) holds WRAITH V3.1.1 (CAT Harness), a private, local security monitor for one owner's own computer. Code answers exact commands, and an optional small local model explains results. Checks only report until the owner grants them and arms a response. Setup, usage, and tests are in [wraith/README.md](wraith/README.md).

[wraith/rust/](wraith/rust/) holds WRAITH (Rust), a second edition of WRAITH written in Rust. It ships signed Linux and Windows builds plus the Rust source, and `wraith verify release-manifest.json` checks the Ed25519 signature and every file hash. See [wraith/rust/README.md](wraith/rust/README.md).

## ATLAS

[atlas/](atlas/) holds ATLAS v1.8.2, an offline-first local AI agent that runs on your own machine with no cloud dependency. It pairs a small local language model with a library of composable bricks and a brick factory that assembles and tests projects from a recipe. It needs only Python 3 and the standard library. Setup, usage, and tests are in [atlas/README.md](atlas/README.md).

## Bots

[bots/](bots/) holds the single-skill bots, [team-roster](bots/team-roster/SKILL.md), [iterative-calibration](bots/iterative-calibration/SKILL.md), and [software-engineer](bots/software-engineer/SKILL.md). Each operational bot has a first-run introduction for a new owner. `lead-capture`, `spreadsheet-cleanup`, and `software-engineer` also keep a helper script in `scripts/`. See [bots/README.md](bots/README.md).

[software-engineer](bots/software-engineer/SKILL.md) is v1.1.1. Its `scripts/swe_gate.py` is a standard-library security and verification gate: AST checks with alias tracking, the shared secret-format table, `.git` skipped by default, and `--exclude`, `--allow` and `--allowlist` for fixture folders while the default scan stays strict.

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
