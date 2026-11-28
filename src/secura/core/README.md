# `secura.core`

The shared core that both Scan and Trip build on.

| File | Purpose |
| --- | --- |
| `models.py` | Every record: `Tool`, `Agent`, `AgentGraph`, `Finding`, `FindingsReport`, `DecoyPlan`, `Decoy`, `Manifest`, `Alert`, and the `Capability` / `Severity` enums |
| `parsers/mcp_json.py` | Reads `.mcp.json` and `.cursor/mcp.json` into `Tool` records. Works out the package each server runs (`npx`, `uvx`, `docker run`, `node`, remote `url`), finds the config line, and notes env vars that look like secrets |
| `config.py` | Loads `secura.yml`: agents, label overrides, suppressions (a reason is required), Trip settings |
| `labeler.py` | Labels each tool from the registry, applies read-only restrictions and `secura.yml` overrides. Unmatched tools become `unknown` |
| `graph.py` | Builds the `AgentGraph`. Without `agents:` in `secura.yml`, each config file is one agent. All tools in an agent are linked to each other |
| `errors.py` | `SecuraError`, which the CLI turns into exit code 2 |

## The record chain

```
config line -> Tool -> Agent -> Finding -> DecoyPlan -> Decoy -> Alert
```

Each record points back to what produced it, so an alert traces to its decoy, its finding
and the config line behind it.

## Adding a config format

Add a module in `parsers/` that returns `ParsedConfig` with `Tool` records, add its path
to `CONFIG_LOCATIONS`, and add a fixture under `tests/fixtures/`. Keep parsers small and
separate so a format change breaks only one of them.

Raw `env` values are kept on `Tool` for the labeler only and are excluded from every
serialized output, because they're often real secrets.
