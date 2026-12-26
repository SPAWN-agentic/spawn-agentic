# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately through the repository's GitHub Security Advisory
form ("Security" tab, "Report a vulnerability") instead of a public issue. Include the affected command
or module, a minimal reproduction, and the impact you observed. Do not include real credentials in a
report; use synthetic fixtures.

## Scope

Winter is a local, offline defensive tool:

- It makes no network requests of its own.
- `gate`, `smoke`, `scan` and `gauntlet --self` only evaluate; they never run the evaluated call.
- `wrap` and `wrap-mcp` execute the child command or MCP server you name and forward only the calls the
  gate allows. `gauntlet --target-cmd` and `--mcp-cmd` start the command you pass in order to probe it.
- `winter scan` only reads local files. It refuses remote targets and requires `--self-repo` or a written
  authorization file.
- Reports redact detected secrets and show only redacted previews.

## Known limitations

See "Honest limits" in [README.md](README.md). In short: `gate` enforces a boundary only when the agent
runtime calls it before dispatch, shell and static checks are pattern-based, the dependency advisories
are an offline snapshot, and `smoke` is a local sandbox. It is no penetration test.
The full threat model is in [THREAT_MODEL.md](THREAT_MODEL.md).
