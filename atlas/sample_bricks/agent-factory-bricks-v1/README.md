# ATLAS Agent Factory Bricks v1

15 standard-library-only Python bricks for building offline agents. Each brick is
`name.py` + `name.json` + `name_sample_input.*` + `name_expected_output.txt`.
Verify any brick by running `python name.py name_sample_input...` and comparing
stdout exactly to `name_expected_output.txt`. Tweak the ALL-CAPS settings at the
top of each `.py` file. Bricks that write files, connect, or talk to a device have
`approval_required: true` in their JSON and default to a safe simulated mode.

| Brick | Summary | Safety | Approval | Provides | Requires |
|---|---|---|---|---|---|
| agent_loop_skeleton | Agent loop with tools and a stop condition. | read_only | false | agent_loop_skeleton | tool_registry, local_llama_server_client |
| tool_registry | Register named tools with descriptions and list them sorted. | read_only | false | tool_registry | none |
| local_llama_server_client | Client for a local llama-server; simulated offline by default, live only when explicitly enabled with approval. | device_io | true | local_llama_server_client | config_loader |
| jsonl_memory_store | Append-only JSON-lines memory store; in-memory in sample mode unless writing is enabled. | writes_files | true | jsonl_memory_store | config_loader |
| golden_test_harness | Compare actual output lines against golden expected lines and report passes. | read_only | false | golden_test_harness | config_loader |
| cli_app_skeleton | Small command-line app skeleton with subcommand dispatch. | read_only | false | cli_app_skeleton | config_loader, logging_setup |
| tkinter_app_skeleton | Tkinter GUI skeleton; headless-safe by default, GUI only when RUN_GUI is enabled. | device_io | true | tkinter_app_skeleton | config_loader |
| file_watcher_task | Watch a folder for changes; deterministic simulated events in sample mode, no polling loop. | read_only | false | file_watcher_task | task_queue, logging_setup |
| config_loader | Load a JSON config file and print its settings sorted by key. | read_only | false | config_loader | none |
| logging_setup | Deterministic log formatting; optional file logging only when enabled. | writes_files | true | logging_setup | config_loader |
| readme_generator | Generate README markdown to stdout; writes a file only when enabled. | writes_files | true | readme_generator | config_loader |
| prompt_template_store | Store and render prompt templates with named placeholders. | writes_files | true | prompt_template_store | config_loader, jsonl_memory_store |
| retry_backoff_helper | Retry with exponential backoff; simulated deterministically with no real sleeping in sample mode. | read_only | false | retry_backoff_helper | logging_setup |
| rate_limiter | Fixed-window rate limiter simulated deterministically with no sleeping. | read_only | false | rate_limiter | config_loader |
| task_queue | In-memory FIFO task queue that processes tasks in order. | read_only | false | task_queue | logging_setup, retry_backoff_helper |

## Safety notes

- `local_llama_server_client` defaults to `SIMULATE = True` and only connects to a
  local llama-server when live mode is explicitly enabled with approval.
- `tkinter_app_skeleton` defaults to `RUN_GUI = False` (headless-safe).
- Writing bricks default to not writing (`WRITE_* = False`) in sample mode.
- No brick deletes files, and no sample run uses the network.
