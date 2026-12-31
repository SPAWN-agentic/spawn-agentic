# ATLAS

ATLAS is a personal, offline-first local AI agent that runs entirely on your own
machine with zero cloud dependency. It pairs a small local language model with a
library of composable "bricks" and a **brick factory** that can assemble, test,
and even extend its own tooling, all offline.

## Highlights

- **100% offline.** Pure Python standard library. Runs from a USB stick or a
  local folder; plug it into any computer.
- **Multi-language coding help.** Writes and explains code line by line across
  Python and a dozen other languages.
- **Brick factory.** Chain building-block bricks into complete, tested projects
  from a single recipe.
- **Gated self-upgrade.** ATLAS can propose changes to its own code, build them
  in a sandboxed copy, run the checker and full test suite there, and apply only
  after explicit approval, with a backup it can undo.
- **Deterministic by design.** AST-bound explanations and verifiable tests, built
  to avoid hallucinated output.

## Requirements

Python 3. No third-party packages required. For real model answers, a local
`llama-server` (e.g. a small Qwen or Llama GGUF model) on `127.0.0.1:8080`.

## Run

From the `atlas/` directory:

- Windows: `atlas.bat`
- macOS: `atlas.command`
- Linux: `atlas.sh`

## Tests

    python -m unittest discover -s tests

GUI tests skip automatically when no display is available.

## License

MIT. See [LICENSE](LICENSE).
