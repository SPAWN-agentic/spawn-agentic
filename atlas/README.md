# ATLAS

<p align="center">
  <img src="assets/atlas.jpg" alt="ATLAS, a red pixel robot" width="240">
</p>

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

- Python 3. No third-party packages required.
- A local model. ATLAS does not ship model weights, so you need at least one GGUF model for real answers.
  - Baseline (required): Qwen2.5-Coder-0.5B-Instruct, Q4_K_M GGUF, about 600 MB of RAM. Download it from [Qwen/Qwen2.5-Coder-0.5B-Instruct-GGUF](https://huggingface.co/Qwen/Qwen2.5-Coder-0.5B-Instruct-GGUF).
  - Recommended main brain: Qwen2.5-1.5B-Instruct, Q4_K_M GGUF, about 1.5 GB of RAM. Download it from [Qwen/Qwen2.5-1.5B-Instruct-GGUF](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF). ATLAS loads one model at a time, so 4 GB of RAM is enough.
- `llama-server` from [llama.cpp](https://github.com/ggml-org/llama.cpp/releases), serving on `127.0.0.1:8080`.

## Model setup

1. Put the `.gguf` file or files in `atlas/brain/models/`.
2. Put `llama-server` in `atlas/brain/bin/<os>/` (`win`, `mac` or `linux`), or anywhere on your PATH.
3. Launch ATLAS. It finds the models automatically, or you can pick one in Settings.

The test suite and `--mock` mode run without a model.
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
