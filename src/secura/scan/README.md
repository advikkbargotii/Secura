# `secura.scan`

Secura Scan: a static, deterministic check. The same files always give the same findings,
with no network calls and no LLM.

| File | Purpose |
| --- | --- |
| `paths.py` | Finds risky paths per agent and assigns severity. Creates stable finding IDs |
| `diff.py` | `--base`: reads the base ref's configs with `git show` into a temp folder, scans them, and marks each finding `new` or `existing` |
| `runner.py` | Glue: load, label, build, find, diff |
| `reporters/terminal.py` | Human output for `scan` and `graph` |
| `reporters/json_report.py` | The findings file, which Trip reads |
| `reporters/sarif.py` | SARIF 2.1.0 for GitHub code scanning |
| `reporters/markdown.py` | The PR comment body, with a hidden marker so the Action updates one comment |

## Path rules

- **high**: every distinct (untrusted source, sensitive data, outbound sink) combination of
  known tools in one agent. One tool can fill several slots; for example `fetch` is both a
  source (web pages) and a sink (requests). Combinations using the same tools are reported once.
- **review**: no high path, but an `unknown` tool could fill the missing role(s). One finding
  per unknown tool.
- **info**: exactly two of the three roles are present.

`executes_code` fills all three roles.

## Finding IDs

`sha256(agent + sorted tool names)[:6]`. No line numbers, so reordering or reformatting a
config keeps every ID, and suppressions keep working.
