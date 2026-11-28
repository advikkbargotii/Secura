# Configuration

## Files Secura reads

| File | Purpose |
| --- | --- |
| `.mcp.json` | MCP servers (Claude Code and others). Read first |
| `.cursor/mcp.json` | Cursor's MCP servers |
| `secura.yml` (or `secura.yaml`) | Agents, label overrides, suppressions, Trip settings. Optional |

## `secura.yml`

```yaml
# Group servers into agents. Without this, each config file is one agent
# (named `mcp` for .mcp.json and `cursor` for .cursor/mcp.json).
agents:
  triage-bot:
    servers: [github, filesystem, fetch]   # server names from any config file

# Set capabilities for a server, by server name or package name.
# Valid: reads_untrusted, reads_sensitive, sends_external, executes_code. [] = harmless.
labels:
  internal-billing:
    capabilities: [reads_sensitive]

# Accept a finding. A missing or empty reason makes the scan fail (exit 2).
suppress:
  - finding: f3a91c
    reason: Outbound access is limited to our own domain

trip:
  receiver_url: http://127.0.0.1:8787   # what decoys point at (`trip plan` can override)
  webhook_url: https://hooks.slack.com/services/...   # or a Discord webhook; optional
  ignore:                                # harmless callers of the receiver
    - user_agent: lychee                 # substring match
      reason: docs link checker
    - source_ip: 10.0.0.5
      reason: uptime monitor
```

An agent that names a server no config defines is an error (exit 2).

## CLI

| Command | Purpose |
| --- | --- |
| `secura scan [PATH]` | Print findings |
| `secura scan -f json\|sarif\|markdown [-o FILE]` | Machine-readable report |
| `secura scan --base REF` | Only findings new since REF |
| `secura graph [PATH] [--json]` | Agents, tools and labels |
| `secura trip plan --from findings.json [--receiver-url URL] [--include-review]` | Propose decoys |
| `secura trip apply [--plan FILE]` | Place decoys |
| `secura trip watch [--host H] [--port P] [--webhook URL]` | Run watcher and receiver |
| `secura trip status` | Decoys and alerts |
| `secura trip remove` | Remove every decoy |

All `trip` commands take `--root` (default: current folder). `--webhook` can also come from
the `SECURA_WEBHOOK_URL` environment variable.

## Files Secura writes

Everything goes in `.secura/` under the Trip root: `plan.json`, `decoys.json`,
`alerts.jsonl`. Add `.secura/` to your `.gitignore`. The decoys are listed in
`decoys.json`, and `secura trip remove` deletes them all.
