# `secura` package

| Module | What it does |
| --- | --- |
| [`cli.py`](cli.py) | The `secura` command (Typer): `scan`, `graph`, and `trip plan/apply/watch/status/remove` |
| [`core/`](core/) | Shared records, config parsers, the labeler and the agent graph |
| [`scan/`](scan/) | Secura Scan: path finder, PR diff and reporters |
| [`trip/`](trip/) | Secura Trip: decoy planner, decoy manager, file watcher, alert receiver |
| [`labels/`](labels/) | The label registry of known MCP servers |

Dependency rule: `scan` and `trip` import from `core` only, never from each other. The
findings JSON file (`FindingsReport` in `core/models.py`) is the only contract between them.
