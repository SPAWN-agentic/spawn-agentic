# WRAITH

WRAITH is a private, local security monitor for one owner's own computer. It keeps its state in one directory. Checks only report until the owner grants them and arms a response. The default arm state is DISARMED, so nothing acts by itself. The monitor is a foreground process, not a Windows service. Windows Defender is only read.

The owner of this installation is the person who runs it. A module does nothing until he grants it. Default is deny.

This is not a complete shield. A person who can read the laptop as the owner can read the database files. The secrets vault and, after `wraith secret init`, the backup archives are encrypted. The live SQLite database is not.

## CAT Harness (V3.1.1)

CAT Harness is the central architecture of WRAITH: a deterministic Python "nervous system"
answers exact commands in code with zero model calls, and a small local model (lazy-loaded
only for open-ended questions, unloaded after `idle_seconds: 90`) explains results in plain
English. The code-first router and a grammar-locked, allowlisted set of read-only tools keep
the model from running anything that changes the computer.

V3.1 adds five features on that spine:

1. **Model switcher and drop-in `.gguf` setup.** One-click setup from the repository root: Windows, double-click `tools/get-models.bat`; Mac/Linux, `./tools/get-models.sh --app wraith`. Put a `.gguf` file in `<data dir>/ai/models/`
   and run `wraith ai model scan`. The scan lists each new file with its SHA-256. After you check
   the file, `wraith ai model scan --trust` registers it. A changed hash is never refreshed silently.
   `wraith ai model list` shows profiles. `wraith ai model use <name>` switches the active
   model. The default profile `general` is the 0.5B Q4_K_M model (`fast` is an alias for it);
   `qwen15b` is the 1.5B Q4_K_M model. In the console, type `model list`, `model scan`, or
   `model use <name>`. The Settings tab has the model switcher; switching unloads the running model
   so the next question loads the selected one.
2. **"What changed?" baseline diff.** `wraith diff baseline` saves startup entries, listening
   ports, and running processes to `<data dir>/baselines/latest.json`. `wraith diff check`
   (console: `check diff`) lists only what was added, removed, or changed. Both accept `--json`.
3. **Offline file triage.** `wraith triage <path>` (console: `triage <path>`, or the Triage tab) inspects one file without opening, running, or uploading it. It reports
   the SHA-256, magic-bytes vs extension mismatches, PE header and Authenticode certificate
   table presence, embedded URLs, and suspicious script, PowerShell, or macro strings, then a
   `LOW` / `MEDIUM` / `HIGH` risk level with evidence. Files over 50 MB are refused.
4. **Opt-in clipboard guard.** Off by default. `wraith clipboard guard --ttl 30` watches the
   clipboard for secret-shaped text (including homoglyph and percent-encoded variants) and
   clears it after the TTL only if it still holds the same secret. It never prints the secret,
   only `[REDACTED]`, the pattern family, and a time. `--once` and `--duration` bound the run.
   The Settings tab has the same opt-in toggle, off by default.
5. **One-command quickstart.** See below.

### V3.1.1 hardening

- **Library containment and ingest scrub.** `wraith feed <folder>` indexes only files whose real
  path stays inside that folder. Links that point outside are skipped and listed. Every extracted
  text passes the shared secret scrubber before it is chunked and stored.
- **Full model hash on every load.** The SHA-256 of the model file is computed each time the model
  loads. Size and modification time are never used in place of the hash.
- **Owner-trusted model scan.** `wraith ai model scan` reports new files and changed hashes and
  registers nothing. `--trust` records them. Non-`.gguf` files no longer count toward the 64-file
  scan limit. A pin proves the file is the one you trusted; it says nothing about where it came from.
- **Helper binary pins.** Optional `ai.server_sha256` and `ai.pdftotext_sha256` in config. When set,
  `llama-server` or `pdftotext` runs only if its SHA-256 matches. `pdftotext` also runs only from an
  absolute path in a folder other accounts cannot write to.
- **Shared secret table.** The CAT fallback scrubber and the AI output guard use the same format table
  as the SPAWN harnesses (`xai-`, `gsk_`, `sk_live_`, separator and dot-split variants, and the rest).
- **Smaller items.** State file notes are capped at 50 per section. Library context and tool results
  are wrapped in `<<<DATA` markers with a line saying they are reference data only. `?` reports no
  longer write the state file. The quickstart checks the download hash before moving the file into
  place. The package version is 3.1.1.

### One-command quickstart

```powershell
# Windows (PowerShell 5.1+)
powershell -ExecutionPolicy Bypass -File scripts\quickstart.ps1
```

```bash
# Linux and macOS
bash scripts/quickstart.sh
```

The script checks Python 3.11+ and system RAM, picks Qwen2.5-0.5B-Instruct Q4_K_M for 8 GB or
less (and for any machine under 16 GB) or Qwen2.5-1.5B-Instruct Q4_K_M for 16 GB or more,
downloads the official GGUF, verifies its SHA-256 before moving it into place, wires `wraith.pth`, writes the CAT Harness
defaults (`idle_seconds: 90`, `router: true`, `doctrine: "lite"`), and prints the launch command.
Options: `--model 0.5b|1.5b` (`-Model` on Windows), `--dry-run` (`-DryRun`), `--skip-download`
(`-SkipDownload`), and `--data-dir` (`-DataDir`).

## Architecture

- **Checks.** Read-only modules: files, startup, network, logins, antivirus, decoys, processes, connections, and integrity. Each stays off until its grant. The monitor runs the granted ones, then the policy engine.
- **Policy engine.** `config.json` maps a finding to an action. A rule marked suggestion-only is recorded and not run.
- **Arm switch.** DISARMED does nothing automatic. DRY RUN records the plan. ARMED runs a rule only when that action's grant, automatic setting, and other gates pass.
- **Actions.** holdfile moves a file into a holding folder. firewallrule adds a `WRAITH-` firewall rule. closeprogram asks a program to close. offline turns off the adapters that are up. None of these run until granted, and automatic close is never a forced close.
- **Lockdown.** One plan: close programs with an open high process or connection finding, block those programs and the blocklist, then go offline. Restore turns the same adapters back on and removes only that lockdown's rules. A decoy finding can start it only when offline's automatic setting was enabled with `--i-understand`.
- **Integrity.** A signed manifest of the package, config, and policy, plus the audit chain and `PRAGMA quick_check`.
- **Self-check.** Inventory, a hardening review, and a TCP connect check of loopback or a registered private host. It never changes a setting and never runs an automatic action.
- **Window.** A Tk window. The window has six tabs: AI, Monitor, Defense, Triage, Optimize, and Settings. AI shows a compact live status readout above the chat. Monitor and Defense each have a read-only Ask AI box. Settings holds the model switcher and the clipboard guard.

## Capability table

| Capability | Gates | Admin |
| --- | --- | --- |
| files, startup, network, logins, antivirus, decoys, processes, connections | That check's `host:` grant and `findings:write` | No |
| integrity | `host:integrity` and `findings:write` | No |
| self_check | `self:read` | No |
| Policy, while DISARMED | Nothing runs | No |
| Policy, dry-run | `wraith defense dryrun` | No |
| Policy, armed | `wraith defense arm --for 2h` (type `ARM`), plus the action's grant and automatic setting | The action's own rule |
| holdfile | Grant `action:holdfile`. Confirm in the window, or enable automatic holdfile | No |
| firewallrule | Grant `action:firewallrule`. Confirm, or enable automatic firewallrule. Private addresses and the gateway are skipped unless you force a manual block | Yes |
| closeprogram | Grant `action:closeprogram`. Automatic close needs `--i-understand` and is never forced. A forced close is a second confirmation | Only if the program is elevated or running as another user |
| offline | Grant `action:offline`. Automatic offline needs `--i-understand` | Yes |
| lockdown | Type `LOCKDOWN`, or an armed decoy rule whose offline automatic setting was enabled with `--i-understand`. At most one automatic lockdown every 30 minutes | Yes |
| Listener and integrity rules | Suggestion only until you set `"auto": true` on that rule | Lockdown and firewall still need admin if you later allow them |
| Self-check inventory and hardening | The owner at the terminal. No grant and no arm state | No |
| Self-check ports | Loopback, or a private host registered with `wraith selfcheck hosts add` | No |
| Window | `wraith app` | Relaunch as admin only for an action that needs it |

## First use

PowerShell 5 does not support `&&`. Chain with `;`. From `C:\Users\user\WRAITH\wraith`:

```powershell
cd C:\Users\user\WRAITH\wraith; py -3 -m venv .venv; .\.venv\Scripts\python -m pip install -e .; .\.venv\Scripts\wraith init
cd C:\Users\user\WRAITH\wraith; .\.venv\Scripts\wraith setup recommended
cd C:\Users\user\WRAITH\wraith; .\.venv\Scripts\wraith module grant files host:files; .\.venv\Scripts\wraith module grant files findings:write; .\.venv\Scripts\wraith module grant startup host:startup; .\.venv\Scripts\wraith module grant startup findings:write; .\.venv\Scripts\wraith module grant network host:network; .\.venv\Scripts\wraith module grant network findings:write; .\.venv\Scripts\wraith module grant logins host:logins; .\.venv\Scripts\wraith module grant logins findings:write; .\.venv\Scripts\wraith module grant antivirus host:antivirus; .\.venv\Scripts\wraith module grant antivirus findings:write; .\.venv\Scripts\wraith module grant decoys host:decoys; .\.venv\Scripts\wraith module grant decoys findings:write; .\.venv\Scripts\wraith module grant processes host:processes; .\.venv\Scripts\wraith module grant processes findings:write; .\.venv\Scripts\wraith module grant connections host:connections; .\.venv\Scripts\wraith module grant connections findings:write; .\.venv\Scripts\wraith module grant integrity host:integrity; .\.venv\Scripts\wraith module grant integrity findings:write
cd C:\Users\user\WRAITH\wraith; .\.venv\Scripts\wraith defense dryrun; .\.venv\Scripts\wraith monitor start
```

Leave that window running. After the dry-run log looks right, stop the monitor and arm for a short time. The arm command asks you to type `ARM`.

```powershell
cd C:\Users\user\WRAITH\wraith; .\.venv\Scripts\wraith monitor stop; .\.venv\Scripts\wraith defense arm --for 2h
```

Automatic lockdown is still off until you grant offline and enable it:

```powershell
cd C:\Users\user\WRAITH\wraith; .\.venv\Scripts\wraith module grant actions action:offline; .\.venv\Scripts\wraith respond auto enable offline --i-understand
```

Open the window with `.\.venv\Scripts\wraith app`. The Defense tab shows the same summary as `wraith defense overview`.

## Requirements

- Python 3.11 or newer. Python 3.13 is supported.
- One third-party package: `cryptography` 50.0.2, which publishes a Windows wheel for Python 3.13 (`cp311-abi3-win_amd64`, usable on 3.11 and newer). pytest is optional and only used to run the tests.
- Disk: the data directory stays small. Logs default to 1 MiB with 3 rotations (at most 8 MiB per file, at most 5 rotations).
- Memory: each command starts, does one thing, and exits, except `wraith monitor start`, which stays in the foreground until `wraith monitor stop`. That process is one Python interpreter. It hashes files in 1 MiB chunks and sleeps between checks. On the machine used to build the earlier phases, a short command was about 23 MB. Keep the monitor under about 60 MB; do not point it at a huge directory (the file check stops after 2000 files and does not hash a file larger than 32 MiB byte-for-byte).
- Network: the program does not open one. Security behavior does not depend on a model or on the internet.
- Dependencies: still only `cryptography`. The monitor uses the standard library (`hashlib`, `winreg` on Windows, `subprocess` for `schtasks`).

The host OS is not decided. The same commands work on Windows, Linux, and macOS. Paths use `pathlib`. POSIX-only file modes are applied when the OS supports them, and skipped otherwise.

## Install

From the project directory.

### Linux

```bash
python3 --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

If `python3 --version` is older than 3.11, install Python 3.11+ from your distribution or from [python.org](https://www.python.org/downloads/) and use that interpreter in the `venv` command.

### macOS

```bash
python3 --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

The system Python on older macOS releases can be older than 3.11. Install Python 3.11+ from [python.org](https://www.python.org/downloads/) if `python3 --version` is too old. A compiler toolchain is not required.

### Windows (PowerShell 5)

PowerShell 5 does not support `&&`. Chain with `;`. From the project directory, for the laptop that has Python 3.13 on the `py` launcher:

```powershell
py -3 -m venv .venv; .\.venv\Scripts\python -m pip install -e .; .\.venv\Scripts\wraith init
```

After a later `pip install -e .`, rebuild the manifest with `wraith integrity build --after-upgrade`.

That install does not include pytest. `cryptography` is installed because it is the only runtime dependency. Later commands use `.\.venv\Scripts\wraith`.

If `py` is not installed, install Python 3.11+ from [python.org](https://www.python.org/downloads/) and enable the launcher. For Unicode output in an old console: `set PYTHONUTF8=1`

Leave the virtual environment active for the commands below. On Linux and macOS you can also run `python -m wraith` without installing the `wraith` script, from this directory, as long as the virtual environment is active or the directory is on `PYTHONPATH`.

## Quickstart

```bash
wraith init
wraith status
wraith module list
wraith module grant self_check self:read
wraith module run self_check
wraith asset add --name laptop --kind host --locator local --description "Owner laptop"
wraith asset list
wraith finding list
wraith audit verify
wraith log tail
wraith shutdown
```

`wraith init` is safe to run again. It applies any new migrations, tightens owner-only file modes on POSIX, and does not reset config or permissions.

Put the data directory somewhere else by setting `WRAITH_HOME` or passing `--home`. The flag wins over the environment variable.

```bash
# Linux and macOS
export WRAITH_HOME="$HOME/wraith-data"
wraith init

# Windows
set WRAITH_HOME=%USERPROFILE%\wraith-data
wraith init
```

`--json` and `--home` may appear before or after the command:

```bash
wraith --home "$WRAITH_HOME" --json status
wraith status --json
```

## Data directory

The default path is `~/.wraith` (`%USERPROFILE%\.wraith` on Windows).

```
WRAITH_HOME/
  config.json          validated configuration, no secrets
  wraith.db            SQLite database (DELETE journal mode, one file)
  logs/
    wraith.log         current log, size-capped, rotated
    wraith.log.1       older rotations, when the cap is reached
  secrets/
    README.txt         what this directory is for
    vault.bin          encrypted secrets, after `wraith secret init`
  monitor.pid          present only while the monitor is running
  monitor.stop         written by `wraith monitor stop`, then removed on exit
```

`config.json` holds the owner name, log limits, the secrets backend (`unavailable`), backup encryption (`none`), and module grants. Unknown keys are refused. Keys such as `password` or `token` are refused. Values that look like keys or tokens are refused.

The database holds:

| Table | Role |
| --- | --- |
| assets | Inventory of assets the owner has authorized. Removal sets `removed_at` and keeps the row. |
| findings | Judgments with severity and a `verified` or `speculative` disposition. |
| investigations | Case records for later phases. |
| events | Append-only audit log with a SHA-256 hash chain. |
| module_runs | One row per module attempt, including denials. |
| monitor_baselines | Fingerprints from the file and startup checks. Replaced after each check. Not the audit log. |
| schema_migrations | Applied schema versions. |

Copy this directory only while no `wraith` command is running, or use `backup export`, which takes a consistent SQLite snapshot.

## Passphrase and secrets

`wraith secret init` asks for a passphrase twice. It must be at least 12 characters. It creates `secrets/vault.bin` and sets backup encryption to `aes-256-gcm`. The passphrase is not written to config, the database, the audit log, or the log file. This build does not use the Windows keyring. You type the passphrase again for each later command. There is no passphrase-change command yet.

```bash
wraith secret init
wraith secret set laptop_key
wraith secret get laptop_key
wraith secret delete laptop_key
```

`set` prompts for the value without echoing it. Do not put the passphrase or the value on the command line. A script can pass one line on `WRAITH_PASSPHRASE_FD` or `WRAITH_SECRET_FD`. A world-readable file is another copy of the secret; a pipe is safer.

The vault uses AES-256-GCM. The key is `hashlib.scrypt` with `n=2**15`, `r=8`, `p=1` (about 32 MiB). Each write uses a new 16-byte salt and a new 12-byte nonce. The header, including those fields and the format version, is authenticated as additional data. A wrong passphrase or a modified file fails with no partial plaintext and no partial write.

Until `secret init`, `wraith secret set` stores nothing.

## Back up to an external drive

Plug in the drive. After `secret init`, export writes `wraith-backup-<stamp>.tar.enc` and a `.sha256` file of those ciphertext bytes. The command prompts for the same passphrase. The backup has its own salt and nonce. `--encrypt` before `secret init` still refuses and writes nothing.

```bash
wraith backup export --to /mnt/wraith-drive/backups
wraith backup verify --from /mnt/wraith-drive/backups/wraith-backup-YYYYMMDDTHHMMSSZ.tar.enc
wraith backup restore --from /mnt/wraith-drive/backups/wraith-backup-YYYYMMDDTHHMMSSZ.tar.enc --to "$HOME/wraith-restore"
```

PowerShell 5, after the install line above:

```powershell
.\.venv\Scripts\wraith secret init; .\.venv\Scripts\wraith backup export --to E:\WRAITH\backups
```

Verify and restore:

```powershell
.\.venv\Scripts\wraith backup verify --from E:\WRAITH\backups\wraith-backup-YYYYMMDDTHHMMSSZ.tar.enc; .\.venv\Scripts\wraith backup restore --from E:\WRAITH\backups\wraith-backup-YYYYMMDDTHHMMSSZ.tar.enc --to C:\WRAITH\restore
```

Restore only creates a new directory. It does not replace the live data directory. Check the checksum from the backup directory before you rely on a copy.

```bash
# Linux
sha256sum -c wraith-backup-YYYYMMDDTHHMMSSZ.tar.enc.sha256

# macOS
shasum -a 256 -c wraith-backup-YYYYMMDDTHHMMSSZ.tar.enc.sha256

# Windows
certutil -hashfile wraith-backup-YYYYMMDDTHHMMSSZ.tar.enc SHA256
```

Before `secret init`, `wraith backup export --to <directory>` still writes a plaintext `.tar`. Do not use that once the vault exists; `secret init` switches export to the encrypted file. Keep the live data in `WRAITH_HOME` and the snapshots on the external drive. The external drive is not the only copy you should have. `status` and each manifest print `audit_head`.

Compare the printed hash with the first field of the `.sha256` file. You can also use Python on any OS:

```bash
python -c "import hashlib,pathlib,sys; p=pathlib.Path(sys.argv[1]); print(hashlib.sha256(p.read_bytes()).hexdigest())" ARCHIVE
```

`status` and each archive manifest print `audit_head`. A later status whose head does not extend a head you wrote down is a sign the log was replaced, not merely appended. The chain detects in-place edits. Someone who rewrites every row and every hash can build a new chain; a saved head is how you notice that.

Plaintext export will not pack extra files dropped in `secrets/`. Encrypted export packs `README.txt` and `vault.bin` only.

## Commands

```
wraith init [--owner NAME]
wraith status
wraith shutdown
wraith asset add --name NAME --kind KIND [--locator TEXT] [--description TEXT]
wraith asset list [--all]
wraith asset remove NAME
wraith finding list [--severity LEVEL] [--disposition verified|speculative]
wraith log tail [--lines N]
wraith audit verify
wraith module list
wraith module grant NAME PERMISSION
wraith module revoke NAME PERMISSION
wraith module run NAME
wraith secret init
wraith secret set NAME
wraith secret get NAME
wraith secret delete NAME
wraith backup export --to PATH [--encrypt]
wraith backup verify --from PATH
wraith backup restore --from PATH --to DIR
wraith portable make DEST
wraith monitor start
wraith monitor stop
wraith monitor autostart enable
wraith monitor autostart disable
wraith defense status
wraith defense overview
wraith defense dryrun
wraith defense disarm
wraith defense arm --for 2h
wraith setup recommended
wraith integrity build [--after-upgrade]
wraith integrity verify
wraith lockdown start
wraith lockdown restore
wraith lockdown status
wraith selfcheck inventory
wraith selfcheck hardening
wraith selfcheck hosts add IP --label NAME
wraith selfcheck ports [HOST]
wraith selfcheck report [--html]
wraith dashboard [--browser]
wraith app [--rich]
wraith shortcut create
```

`audit verify` exits 0 when the chain matches and 1 when it does not. `--encrypt` before `secret init` exits 1 and writes no archive. After `secret init`, export writes an encrypted archive whether or not you pass `--encrypt`.

Permissions a module may declare:

| Permission | Allows |
| --- | --- |
| `self:read` | This installation's paths, file modes, and process counters |
| `assets:read` / `assets:write` | The authorized-asset inventory |
| `findings:read` / `findings:write` | Findings |
| `investigations:read` / `investigations:write` | Investigations |
| `audit:read` | The audit log |
| `backup:export` / `backup:restore` | Creating or restoring a backup archive |
| `secrets:read` / `secrets:write` | The encrypted vault. No current module declares these. |
| `config:read` | Non-secret configuration |
| `host:files` | Hash configured files and report changes. Does not modify them. |
| `host:startup` | Read startup entries and report changes. Does not modify them. |
| `host:network` | Read listening ports and established connections. Does not connect or scan. |
| `host:logins` | Read sign-in sessions a normal user can see. Does not elevate. |
| `host:antivirus` | Read Windows Defender status. Does not change Defender. |
| `host:decoys` | Read decoy files and report changes. Does not modify them. |
| `host:processes` | List this computer's processes and report risky ones. Does not close them. |
| `host:connections` | List this computer's connections and report new ones. Does not block them. |
| `host:integrity` | Read WRAITH's own files, audit log, and database and report changes. Does not modify them. |
| `action:holdfile` | Move a confirmed file into the holding folder. Does not delete it. |
| `action:firewallrule` | Add or remove one WRAITH firewall rule. Does not change Defender. |
| `action:closeprogram` | Close one confirmed program. Does not close Windows or WRAITH. |
| `action:offline` | Turn this computer's own adapters off, and turn those same adapters back on. |

The owner using the CLI is the authority for `init`, asset changes, grants, export, the portable copy, and monitor start, stop, and autostart. Those commands are the approval. A module is not the owner. `self_check` requires `self:read` and only reports facts. It does not create findings and it does not change the system. `files`, `startup`, `network`, `logins`, `antivirus`, and `decoys` also require `findings:write`, because a change becomes a verified finding. Until both permissions are granted, the module does not run. `action:holdfile`, `action:firewallrule`, `action:closeprogram`, and `action:offline` are granted to the `actions` module and still wait for a confirm dialog. Automatic responses stay disarmed until `wraith defense arm`. See `docs/ACTIONS.md` and `docs/DEFENSE.md`.

Exit codes: `0` success, `1` operational error (including a failed audit check or a denied module), `2` bad usage.

## Portable folder

`wraith portable make DEST` copies this install into a new folder. `DEST` must be empty and outside both the data directory and the install folder. The copy contains the `wraith` package, `pyproject.toml`, the docs, a `data` directory, and two launchers: `wraith.cmd` and `wraith.ps1`.

The data directory in that folder is a snapshot of the current one, including `config.json`, `wraith.db`, the log, and `secrets/vault.bin` when the vault exists. The vault bytes are copied as they are. The passphrase is not read. An encrypted backup you already exported is not modified, and `backup verify` still accepts it.

A marker file, `.wraith-portable`, contains the relative path `data`. The launchers set `WRAITH_HOME` from their own directory (`%~dp0` in `cmd`, `$PSScriptRoot` in PowerShell) when the variable is unset. `--home` wins, then `WRAITH_HOME`, then the marker, then `~/.wraith`. Moving the folder to another drive letter keeps the data directory next to the code. `python.path` in the folder records the interpreter that created the copy, so the launcher can find `cryptography` in that environment. That path is the interpreter, not the data directory. If it is gone, the launcher tries `py -3` and then `python`.

PowerShell 5, from the project directory:

```powershell
.\.venv\Scripts\wraith portable make E:\WRAITH; E:\WRAITH\wraith.cmd status
```

After you move `E:\WRAITH` to `F:\WRAITH`, `F:\WRAITH\wraith.cmd status` uses `F:\WRAITH\data`. If you had enabled autostart before the move, run `autostart enable` again so the login entry points at the new launcher.

## Monitor

The monitor is documented in `docs/MONITOR.md`. Short form:

```powershell
.\.venv\Scripts\wraith module grant files host:files; .\.venv\Scripts\wraith module grant files findings:write; .\.venv\Scripts\wraith module grant startup host:startup; .\.venv\Scripts\wraith module grant startup findings:write; .\.venv\Scripts\wraith module grant network host:network; .\.venv\Scripts\wraith module grant network findings:write; .\.venv\Scripts\wraith module grant logins host:logins; .\.venv\Scripts\wraith module grant logins findings:write; .\.venv\Scripts\wraith module grant antivirus host:antivirus; .\.venv\Scripts\wraith module grant antivirus findings:write; .\.venv\Scripts\wraith monitor start
```

`wraith monitor stop`, from another window, writes `monitor.stop`. The running process exits on its own. It is not a Windows service and it does not need an administrator account. `wraith monitor autostart enable` adds a per-user Run value named `WRAITH`. `autostart disable` removes it. Autostart is off until you enable it.

`files` hashes the user Startup folder, the hosts file, and this package's code unless `config.json` lists `monitor.paths`. `startup` reads HKCU and HKLM `Run` and `RunOnce` with `winreg` read-only, both Startup folders, and `schtasks /query /fo csv`. `network` reads `netstat -ano` and `tasklist /fo csv`. `logins` reads `query user` and the last interactive user. `antivirus` reads Defender with `Get-MpComputerStatus`. `decoys` compares placeholder files you added with `wraith decoy add` and reports a high finding when one is changed, deleted, or renamed. `processes` lists running programs and reports ones started from temp or downloads folders, or unsigned programs in a user-writable folder. It does not close them. The first successful check stores a baseline and writes no findings. Later checks record a verified finding and an audit event. None of the checks edit, delete, connect, scan, or change Defender. Confirmed moves live in `docs/ACTIONS.md`. What a normal account cannot read is listed in `docs/MONITOR.md`.

The default interval is 3600 seconds (`config.monitor.interval_seconds`, from 60 to 86400). `status` reports `monitor_running`. `daemon` stays no, because this is not a service.

`wraith app` and `wraith dashboard` open a Tkinter window. `wraith app --rich` uses pywebview when that extra and WebView2 are available. `wraith dashboard --browser` opens the browser. `wraith shortcut create` puts a desktop shortcut on Windows that starts the Tk window with pythonw. Passphrase prompts say that typing is hidden. See `docs/DASHBOARD.md`.

## AI analyst (WRAITH 3.0)

An optional, local, read-only analyst. Full guide: `docs/AI.md`.

- **Local only.** A llama.cpp `llama-server` runs as a child process on 127.0.0.1. Nothing else on the network is contacted. It starts on the first question and stops after `ai.idle_seconds` (default 90) idle, when the window closes, and after each CLI `ask`.
- **Verified models.** A model loads only when its SHA-256 is set in config and matches. The full hash runs on every load. Named profiles let you swap models (`general`, later `code`, later a bigger one).
- **Library.** `wraith feed <file|folder>` indexes txt, md, html, pdf and code into `<data>\library\index.db` (BM25 keyword search). `wraith feed` with no path indexes the `library` folder in the data directory. Answers cite chunks as `[D#-C#]` with the source file.
- **Doctrine.** `<data>\ai\doctrine.txt` (editable): WARFARE, PRECISION (FACT vs HYPOTHESIS, evidence on every claim), FORWARD MOVEMENT (one NEXT ACTION for the owner to approve). Defense-only.
- **Read-only.** The model can read findings, the event log, the audit chain state, the defense state, the self-check report and the library, through an allowlist of read-only tools on a read-only database connection. It cannot change the safety switch, logs, config, gates or Defender. Every prompt, tool call and answer is in the audit chain.
- **Phases 3 and 4** (self-upgrade, laptop-changing actions) are disabled stubs.

```
wraith ai status                     # paths, profiles, library size
wraith ai hash <file>                # SHA-256 (same value as certutil)
wraith ai model set general --path general.gguf --sha256 <hash>
wraith ai model use general
wraith feed C:\Users\you\Documents\library
wraith ask "Triage my high findings"
wraith app                           # AI tab in the window
```

## Tests

```bash
python -m pytest
```

The AI tests (`tests/test_ai.py`) mock llama-server and HTTP and run offline. The tests cover config validation, migrations, the audit hash chain, the permission model, redaction, the CLI paths above, the portable folder, and the monitor. File, registry, and `schtasks` calls are mocked so the suite runs on Linux. They use a temporary data directory.

## Boundaries

WRAITH in this phase:

- Stores one owner's inventory, findings, investigations, audit events, and module runs on the local disk.
- Treats an asset row as authorization. There is no command to add an asset the owner does not authorize.
- Separates observation (`self_check`), analysis (findings, written by later modules), and authority (the owner at the terminal, and grants in config).
- Keeps credentials in the encrypted vault after `secret init`. Config and the database do not hold those values. Before init, secret commands store nothing.
- Redacts common key and token shapes before they reach the log or the audit detail.
- Records security-relevant actions in an append-only hash chain.

A stolen laptop, a malicious program running as the owner, or a plaintext backup on a lost drive are outside what this phase can stop. Do not describe the result as complete protection.

## Roadmap

The owner framework is `docs/WRAITH_FRAMEWORK.txt`. Its roadmap is the source for the phase names below. Phase 2 in that document is memory, encryption, the asset inventory, and backup and recovery. The asset inventory was already in the foundation. This tree now has the encrypted vault and encrypted backup/restore. Observation stays separate from analysis, analysis stays separate from authority, and an assistant stays optional and off the security path.

**Phase 2 - Memory.** Encrypted secrets file and encrypted backups are implemented. The live SQLite file is still unencrypted. Structured records (assets, findings, investigations, audit) are the memory store. There is no passphrase rotation command.

**Phase 3 - Defensive capabilities.** A foreground monitor hashes configured files, reads startup entries, lists local listeners and connections, reads sign-in sessions a normal account can see, and reads Windows Defender status. It reports findings and does not change the machine. It does not read the Security event log, scan other hosts, or change Defender. Asset discovery, privacy assessments, and a report beyond `finding list` are not started.

**Phase 4 - Intelligence.** Optional local AI inference is implemented as a read-only analyst (WRAITH 3.0, see `docs/AI.md`). External threat intelligence and investigation workflows are not started. Security functions stay usable with no model and no network, and the AI never acts.

**Phase 5 - Mobile interface.** A responsive dashboard, authenticated communications, remote commands, and notifications. Remote access stays off until that phase, and the laptop backend is not exposed to the public internet. Not started.

**Phase 6 - Advanced capabilities.** Isolated adversarial simulations on owned or explicitly authorized systems, controlled remediation, self-assessment, and further modules. Offensive testing stays on a separate permission from ordinary defense. Not started.

Section XIX of the framework is still open. `ARCHITECTURE.md` lists those items and the encryption choices this phase implemented because they were specified for it.

## WRAITH (Rust)

[rust/](rust/) holds WRAITH (Rust), a second edition of WRAITH written in Rust. It is a local defensive security tool with a command-line program (`wraith`) and a desktop window (`wraith-ui`), for Linux and Windows. It starts disarmed, and actions that change the system need the owner to arm it.

The folder contains the signed release: the Linux and Windows builds, `release-manifest.json`, `release.pub`, and the Rust source in `rust/source/`. Check it from inside `rust/`:

```
./wraith verify release-manifest.json
```

Verification checks the Ed25519 signature against the pinned public key and rejects any changed, missing, or unlisted file. Build steps are in [rust/README.md](rust/README.md).

## Layout of this repository

```
wraith/
  cli.py            argparse commands
  config/           JSON config, schema checks, defaults
  core/             lifecycle, permission vocabulary, module registry
  db/               SQLite connection, migrations, audit chain, records
  logging/          rotating size-capped logs and redaction on write
  modules/          self_check, files, startup, network, logins, antivirus
  monitor/          foreground loop, hashing, startup, network, logins, antivirus
  backup.py         tar snapshot, encrypted export, verify, restore
  portable.py       self-contained folder and the home marker
  secrets.py        unavailable store, or the encrypted vault
  vaultfmt.py       AES-256-GCM + scrypt file format
  passphrase.py     terminal prompt for the passphrase
  redact.py         redaction helper
  ai/               local AI: llama-server adapter, library, doctrine, read-only tools
tests/
docs/MONITOR.md
ARCHITECTURE.md
```

`wraith/logging` is a package inside this project. Imports of the Python standard library `logging` stay absolute (`import logging`). That is deliberate, so the standard logger and this package do not get mixed up.
