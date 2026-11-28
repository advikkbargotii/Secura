# Architecture

```
 .mcp.json / .cursor/mcp.json / secura.yml
                 │
          ┌──────▼───────┐
          │     core     │  parse → label → AgentGraph
          └──┬────────┬──┘
             │        │
      ┌──────▼──┐  ┌──▼────────┐
      │  scan   │  │   trip    │
      │ paths   │  │ planner   │◄── findings.json (the only link)
      │ diff    │  │ decoys    │
      │ reports │  │ watcher   │──► alerts.jsonl / webhook
      └────┬────┘  │ receiver  │
           │       └───────────┘
   terminal / JSON / SARIF / PR comment
```

Scan runs in CI and reports to the developer. Trip plans decoys from Scan's findings, then
watches the running agent.

## Data model

| Record | Key fields | Produced by |
| --- | --- | --- |
| Agent | `name`, `tools`, `source_file` | Graph builder |
| Tool | `name`, `package`, `capabilities`, `env_secrets`, `label_source`, `scope_paths`, `source` | Parser, labeler |
| AgentGraph | `agents`, `edges` | Graph builder |
| Finding | `id`, `severity`, `agent`, `path`, `evidence`, `status` | Path finder |
| DecoyPlan | `finding_id`, `decoy_type`, `location` | Planner |
| Decoy | `id`, `finding_id`, `type`, `location`, `token`, `created_at` | Decoy manager |
| Alert | `decoy_id`, `finding_id`, `signal`, `timestamp`, `context` | Watcher, receiver |

## Design decisions

- **No LLM, no network in the core.** Scan is deterministic, so it's safe to run on every PR.
- **Tools in one agent are all connected.** Anything a tool returns enters the model's
  context. That over-reports on purpose, because a prompt injection can bridge any two tools.
- **`unknown` is never safe.** It produces a review finding instead of silence.
- **Report only what a PR adds.** `--base` keeps the check useful on every PR.
- **Stable IDs** come from the agent and tool names, never line numbers.
- **Scan and Trip never import each other.** The findings JSON is the contract, so either
  can change or ship alone.
- **Detect, don't block.** Trip never interferes with the agent.
- **Two runtime signals.** A file open catches the read; a token use catches the
  exfiltration even after the data has left.
