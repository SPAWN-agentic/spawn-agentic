# ATLAS Python Power Bricks v1

25 bricks. Each brick: `name.py` + `name.json` + `name_sample_input.*` + `name_expected_output.txt`.
Python standard library only, Windows-friendly, no network, no deleting files.
Run: `python name.py name_sample_input...` and compare stdout to the expected output file exactly.
ALL-CAPS tweak settings are at the top of each `.py` and listed in `tweak_points` in its `.json`.

| Brick | Category | Safety | Approval | Provides | Requires | Summary |
|---|---|---|---|---|---|---|
| `argparse_cli_skeleton` | cli | read_only | false | argparse_cli_skeleton | - | argparse CLI skeleton with a greeting command. |
| `calendar_date_utilities` | utilities | read_only | false | calendar_date_utilities | - | Date utilities; input YYYY-MM-DD. |
| `csv_to_sqlite_loader` | data | writes_files | true | csv_to_sqlite_loader | - | Load a CSV file into a SQLite table. |
| `duplicate_file_finder` | files | read_only | false | duplicate_file_finder | - | Find duplicate files by hash in a folder (report only). |
| `extract_function_helper` | code | read_only | false | extract_function_helper | - | Wrap selected code lines into a named function (ast-checked). |
| `file_diff_viewer` | text | read_only | false | file_diff_viewer | - | Show a unified diff between two text blocks. |
| `folder_size_report` | files | read_only | false | folder_size_report | - | Report total size and largest files in a folder. |
| `import_dependency_lister` | code | read_only | false | import_dependency_lister | - | List imports used by a Python source file (ast). |
| `json_csv_converter` | data | read_only | false | json_csv_converter | - | Convert JSON list-of-objects to CSV, or CSV to JSON. |
| `log_file_parser` | text | read_only | false | log_file_parser | - | Parse log lines and summarize counts by level. |
| `markdown_to_html` | text | read_only | false | markdown_to_html | - | Convert simple Markdown (headings, bold, lists) to HTML. |
| `notes_search` | productivity | read_only | false | notes_search | - | Search notes; first line is query, notes separated by ---. |
| `password_strength_checker` | security | read_only | false | password_strength_checker | - | Score password strength (never stored or printed back). |
| `regex_tester` | text | read_only | false | regex_tester | - | Test a regex pattern against text and list matches. |
| `rename_variable_ast` | code | read_only | false | rename_variable_ast | - | Rename a variable safely using ast (first line: # rename: old -> new). |
| `sched_task_timer` | automation | read_only | false | sched_task_timer | - | Run a delayed task with sched (delay from input seconds). |
| `sqlite_readonly_query_runner` | data | read_only | false | sqlite_readonly_query_runner | - | Run a read-only SELECT query (demo in-memory DB if DB_PATH empty). |
| `text_adventure_engine` | game | read_only | false | text_adventure_engine | - | Tiny text adventure engine; input is one command per line. |
| `text_statistics` | text | read_only | false | text_statistics | - | Word, sentence, and reading statistics for text. |
| `tkinter_form_skeleton` | gui | read_only | false | tkinter_form_skeleton | - | Tkinter form app skeleton (set RUN_GUI=True to launch). |
| `tkinter_list_detail_skeleton` | gui | read_only | false | tkinter_list_detail_skeleton | - | Tkinter list + detail app skeleton (set RUN_GUI=True to launch). |
| `todo_list_json` | productivity | writes_files | true | todo_list_json | - | To-do list stored in a JSON file; input lines: add X / done N / list. |
| `traceback_explainer` | code | read_only | false | traceback_explainer | - | Explain a Python traceback's error in plain language. |
| `unit_converter` | utilities | read_only | false | unit_converter | - | Convert units; input like: 100 cm to m. |
| `unittest_generator` | code | read_only | false | unittest_generator | - | Generate a unittest test file skeleton for a function. |

Verified: 25/25 bricks run against sample input with stdout matching expected output exactly.
