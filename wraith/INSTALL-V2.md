# WRAITH AI v2 (AI 3.1.0): laptop install and rollback

Built and tested on the box only. Nothing here has run on the laptop yet.
Target: ASUS VivoBook E510MA, Pentium N5030, 4 GB, Windows 11, PowerShell 5.1.
Program folder: C:\Users\user\WRAITH\wraith (repo root, with .venv inside).
Data folder: C:\Users\user\.wraith

Run every block in **Windows PowerShell** (not as admin unless noted), one block at a time.

## 1. Stop WRAITH and back up

Close the WRAITH window first.

```powershell
cd C:\Users\user\WRAITH\wraith
.\.venv\Scripts\wraith.exe monitor stop        # "monitor is not running" is fine
$ts = Get-Date -Format 'yyyyMMdd-HHmm'
robocopy C:\Users\user\WRAITH\wraith "C:\Users\user\WRAITH\wraith-pre-v2-$ts" /E /XD __pycache__ /NFL /NDL /NJH /NP
Copy-Item C:\Users\user\.wraith\config.json "C:\Users\user\WRAITH\config-pre-v2-$ts.json"
"Backup: C:\Users\user\WRAITH\wraith-pre-v2-$ts"
```

robocopy exit codes 0-7 mean success. Write down the backup folder name.

## 2. Extract over the program folder (keeps .venv)

Put wraith3-ai-v2.zip in Downloads, then:

```powershell
Remove-Item "$env:TEMP\wraith-v2" -Recurse -Force -ErrorAction SilentlyContinue
Expand-Archive -LiteralPath "$env:USERPROFILE\Downloads\wraith3-ai-v2.zip" -DestinationPath "$env:TEMP\wraith-v2" -Force
robocopy "$env:TEMP\wraith-v2" C:\Users\user\WRAITH\wraith /E /NFL /NDL /NJH /NP
cd C:\Users\user\WRAITH\wraith
.\.venv\Scripts\python.exe -c "import wraith, wraith.ai; print(wraith.__file__); print(wraith.ai.AI_VERSION)"
```

Expect a path under C:\Users\user\WRAITH\wraith\wraith\ and 3.1.0. If it prints 3.0.0 or a
site-packages path, reinstall from the folder, offline:

```powershell
.\.venv\Scripts\python.exe -m pip install --no-deps --no-build-isolation --no-index .
```

## 3. Config (optional; defaults are already the v2 settings)

No config edit is needed. Existing config.json files load unchanged. To tune, add keys inside
"ai" in C:\Users\user\.wraith\config.json (strict JSON; unknown keys are refused):

| key | default | meaning |
|---|---|---|
| max_tokens | 150 | answer cap (was 400) |
| repeat_penalty | 1.15 | stops reply loops |
| stop | im_end, endoftext, im_start, </tool>, </tool_call> | Qwen stop strings |
| stream | true | text appears while it is generated |
| request_timeout_seconds | 600 | whole-request deadline (was hard-coded) |
| doctrine | "lite" | "lite" (172 tokens) or "full" (517 tokens) |
| context_chunks | 1 | library chunks per question, 0-1 recommended |
| max_tool_rounds | 1 | tool rounds per question |
| tool_result_chars | 600 | tool result cap sent to the model |
| threads | 0 | 0 = model profile (4); set 3 or 4 after the benchmark |
| router | true | code answers exact questions, no model |
| pause_monitor | true | monitor checks wait while the model generates |
| optimizer_pack | C:\\ProgramData\\LaptopOpt\\pack | LaptopOpt pack folder |
| optimizer_log | C:\\ProgramData\\LaptopOpt\\logs\\laptopopt.log | drift log |

Example: "ai": { ..., "threads": 3 }

## 4. Check it works

```powershell
cd C:\Users\user\WRAITH\wraith
.\.venv\Scripts\wraith.exe ai status
.\.venv\Scripts\wraith.exe ask "what is 2+3*4"          # instant, no model
.\.venv\Scripts\wraith.exe ask "what is 1/0"            # safe answer, no crash
.\.venv\Scripts\wraith.exe ask "laptop stats"           # CPU, RAM, commit, top processes, Defender
.\.venv\Scripts\wraith.exe ask "check drift"            # reads the LaptopOpt log
.\.venv\Scripts\wraith.exe ask "explain the newest finding"   # model, streams
```

Tests (only if pytest is already in the venv; nothing is downloaded):

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests\test_ai_v2.py tests\test_ai.py
.\.venv\Scripts\python.exe -m pytest -q
```

Known: about 5 tests in the older suite fail on Windows only (seen before v2).

## 5. Threads benchmark (3 vs 4)

Plugged in, Chrome closed, laptop idle. Takes several minutes per setting.

```powershell
.\.venv\Scripts\wraith.exe ai bench --threads 3 4 --runs 3
```

The last two lines are medians per thread count (ttft, total seconds, tokens/s from llama-server).
Keep the faster one by setting "threads" in config (step 3). Run 1 includes no load time; runs 2-3
reuse the cached prompt, so their ttft is lower.

## 6. Optimizer from WRAITH

- Read-only, run on request: "optimize pc measure" (15 s sample, writes one snapshot in the pack's
  snapshots folder), "check drift".
- Changes: "optimize my pc", "enforce the config", "rollback the optimizations" (add "dry run" to
  preview). In the WRAITH window it shows a one-time phrase such as CONFIRM APPLY 7F3A2C; nothing runs
  until you type that exact phrase (valid 120 s, one use). From the CLI, ask never runs them; use
  wraith optimize apply|enforce|rollback [--dry-run], which asks you to type the action word.
- Apply/Enforce/Rollback need admin rights. Start WRAITH (or the terminal) as administrator for
  those, or run the pack's Invoke-OptimizePC.ps1 directly as before.

## Rollback

```powershell
# Close the WRAITH window first.
cd C:\Users\user\WRAITH
.\wraith\.venv\Scripts\wraith.exe monitor stop
$bak = (Get-ChildItem C:\Users\user\WRAITH -Directory -Filter 'wraith-pre-v2-*' | Sort-Object Name | Select-Object -Last 1).FullName
$cfg = (Get-ChildItem C:\Users\user\WRAITH -File -Filter 'config-pre-v2-*.json' | Sort-Object Name | Select-Object -Last 1).FullName
"Restoring $bak and $cfg"
Rename-Item C:\Users\user\WRAITH\wraith "wraith-v2-removed-$(Get-Date -Format 'yyyyMMdd-HHmm')"
robocopy $bak C:\Users\user\WRAITH\wraith /E /NFL /NDL /NJH /NP
Copy-Item $cfg C:\Users\user\.wraith\config.json -Force
Remove-Item C:\Users\user\.wraith\monitor.pause -ErrorAction SilentlyContinue
.\wraith\.venv\Scripts\python.exe -c "import wraith.ai; print(wraith.ai.AI_VERSION)"   # expect 3.0.0
```

Restoring config.json matters: the old build refuses the new "ai" keys if you added any.
If step 2 needed the pip reinstall, run it again from the restored folder.
C:\Users\user\.wraith\ai\doctrine-lite.txt is left behind; it is harmless.
