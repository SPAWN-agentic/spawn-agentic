# WRAITH (Rust Edition)

Lean, local-only defensive security prototype in Rust (second edition of WRAITH V3.1), designed for low-RAM Windows 11 laptops (4 GB RAM, Pentium Silver).

## Architecture
- **wraith-core**: ChaCha20-Poly1305 AEAD encrypted settings/state (Windows DPAPI under `cfg(windows)`, 0600 local file-key fallback on Linux), append-only SHA-256 hash-chained encrypted audit log, default-deny permissions, `DISARMED / DRYRUN / ARMED` gate with TTL + confirmation phrase, offline pre-click file triage (50 MiB cap, magic-vs-extension, PE Authenticode table, URL/script heuristics), deterministic baseline diff, approval-gated reversible `netsh advfirewall` defense, **Public Wi-Fi Shield** (untrusted Wi-Fi detection, Windows 11 native DoH via Quad9/Cloudflare, inbound/LAN/plaintext blocking, 120s captive-portal window, pure-logic MITM detector, kill switch + one-click restore), loopback-only (`127.0.0.1`) 0.5B/1.5B `llama-server` console with GBNF read-only tool guard, and Ed25519 release signing/verification.
- **wraith-cli** (`wraith`): Command-line interface and `wraith verify <manifest.json>` with pinned Ed25519 public key.
- **wraith-ui** (`wraith-ui`): Single-screen, non-scrolling native `egui/eframe` GUI (glow renderer, runtime OS monospace font, zero bundled font bloat) with Amber BIOS palette, Shield Status Badge, Monitor/Defense/File Triage/Settings tabs, live Details strip, and read-only 0.5B AI Console.

## Host monitoring
Windows process and connection monitoring is read-only and refreshes every 5 seconds in the Monitor tab. It uses ToolHelp32 and QueryFullProcessImageNameW (fallback: tasklist /fo csv /nh), and IP Helper GetExtendedTcpTable and GetExtendedUdpTable for IPv4 and IPv6 (fallback: netstat -ano). The first successful poll establishes a network baseline; later polls flag new non-loopback, non-link-local listeners and connections from previously unseen processes. Use the page buttons to view more entries without scrolling.

## Anti-Spy & Active Defense
- **Webcam & Mic Sentinel**: Reads `HKCU`/`HKLM` `CapabilityAccessManager\ConsentStore\{webcam,microphone}` (including `NonPackaged`) to alert when `LastUsedTimeStart > 0 && LastUsedTimeStop == 0`. Armed blocking sets per-app `Value=Deny` and records the prior value for exact restore without disabling hardware or touching drivers.
- **Outbound Exfil Watch**: Baselines remote destinations per process, flags IO write-volume spikes via `GetProcessIoCounters` (chosen over `GetPerTcpConnectionEStats` to avoid elevation/ETW fragility), and detects low-jitter beaconing (coefficient of variation below threshold over N+ samples). Armed kill-connection uses `SetTcpEntry(MIB_TCP_STATE_DELETE_TCB)` (**IPv4 only**) paired with a reversible `WRAITH-KILLCONN-*` block rule.
- **Auto-Response Engine**: Default-deny `if <trigger> then <action>` rules stored in encrypted state with per-target cooldown, `DRYRUN` logging, and one-click **Undo All WRAITH Responses**. Actions: `isolate-process` (`WRAITH-ISO-*` in/out rules, no process killing), `kill-connection`, and `flip-kill-switch`.
- **USB & Adapter Guard**: Read-only baseline diff of connected USB devices (`pnputil /enum-devices /connected`) and network adapters (`GetAdaptersAddresses`).

## Elevation Choice (Windows)
Both Windows executables embed an `asInvoker` UAC manifest, so monitoring and read-only CLI commands work without elevation. Arming, firewall changes, shield changes, the kill switch, response and undo actions, and camera/microphone Deny/restore require administrator privileges. Run the CLI from an administrator terminal for those actions, or choose **Relaunch as administrator** in the UI. The DISARMED / DRYRUN / ARMED gates and confirmation phrase still apply. No background service is installed. Without administrator privileges, some process and connection details may be unavailable; the Monitor view indicates this.

## Models & Local Storage
- Encrypted state & audit log: `%USERPROFILE%\.wraith\` (or `WRAITH_DATA_DIR`).
- Drop-in `.gguf` models: `%USERPROFILE%\.wraith\ai\models\`.
- Network access: strictly `127.0.0.1` loopback to `llama-server`, plus OS DoH resolver configuration when Public Wi-Fi Shield is active. Never modifies Windows Defender or gaming software.

## Verify a Release
```
wraith verify release-manifest.json
```

Verification recursively checks the release folder and rejects unlisted files. Only `release-manifest.json` and an optional `release-manifest.json.sig` may appear without being listed. Every file under `source/` is listed and signed.

## Building from Source
Rust 1.85.1 or later is required. From the `source/` directory, run:
```
cargo test --offline --locked --workspace
cargo clippy --offline --locked --workspace --all-targets
```
Offline builds require the dependencies in `Cargo.lock` to be cached in Cargo's registry or vendored separately; dependencies are not bundled. Drop `--offline` to download them from crates.io. Clippy is installed with `rustup component add clippy`.

For Windows GNU builds, install the `x86_64-pc-windows-gnu` target and MinGW-w64 (`x86_64-w64-mingw32-gcc` and `x86_64-w64-mingw32-windres`). On native Windows GNU, `windres` on PATH also works. MSVC builds embed the same manifest through the MSVC linker.
```
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc cargo build --release --offline --locked --workspace --target x86_64-pc-windows-gnu
```
For reproducible release builds, set `RUSTFLAGS` with `--remap-path-prefix` entries for your home directory, Cargo home, Rustup home and workspace root.

## License
MIT. See [LICENSE](LICENSE).
