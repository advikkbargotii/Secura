# Secura

[![CI](https://github.com/advikkbargotii/Secura/actions/workflows/ci.yml/badge.svg)](https://github.com/advikkbargotii/Secura/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Secura finds how an AI agent could be hijacked, then plants decoys that reveal when it happens.**

An agent becomes dangerous when one setup combines **untrusted input**, **sensitive data**
and **a way to send data out**. A single config change or PR can complete that combination,
and normal code scanners don't look for it. Secura does, with two tools under one CLI:

- **Secura Scan** traces those risky paths in an agent's MCP config and comments on the PR
  that introduces one. Static, deterministic, no LLM, no network.
- **Secura Trip** plants decoys along the risky paths Scan found and raises an alert when a
  running agent touches one.

Scan's findings decide where Trip places its decoys, so **an alert names the exact path
that was abused.**

```
$ secura scan examples/vulnerable-agent      # after a PR adds the `fetch` tool
HIGH   326e73  agent 'mcp'
  Untrusted input can reach sensitive data and leave the system
    - github           untrusted input
    - filesystem       sensitive data
    - fetch            an outbound channel
    at .mcp.json:3  "github": {
    at .mcp.json:10  "filesystem": {
    at .mcp.json:14  "fetch": {
  fix: remove or restrict the outbound tool (fetch), e.g. an allowlist of domains; ...

$ secura trip status
Alerts (2):
  Secura Trip ALERT: decoy file was opened (workspace/old/.env.backup). decoy=d98f98ea finding=326e73
  Secura Trip ALERT: decoy token was used (workspace/old/.env.backup). decoy=d98f98ea finding=326e73
```

## Install

Python 3.11+.

```bash
pip install git+https://github.com/advikkbargotii/Secura
# or, from a clone:
pip install -e ".[dev]"
```

## Quick start

```bash
# 1. See what Secura thinks your agent can do
secura graph .

# 2. Find risky paths (exit 1 if there's a new high finding)
secura scan .

# 3. Only what this branch adds, compared with main
secura scan . --base origin/main

# 4. Plant decoys on the risky paths and watch them
secura scan . -f json -o findings.json
secura trip plan --from findings.json     # proposes only, writes .secura/plan.json
secura trip apply                         # places decoys, records .secura/decoys.json
secura trip watch                         # file watcher + alert receiver
secura trip status                        # decoys and alerts
secura trip remove                        # removes every decoy in the manifest
```

Run the whole demo (scan, PR, decoys, attack, alerts, cleanup) in one go:

```bash
bash examples/vulnerable-agent/run_demo.sh
```

## How Scan works

1. **Load** `.mcp.json`, then Cursor's `.cursor/mcp.json`, and `secura.yml` if present.
2. **Normalize** each server into a Tool record (package, args, secrets, config line).
3. **Label** each tool from the [label registry](src/secura/labels/) by package name.
   Anything unrecognized is `unknown`, and `unknown` is never treated as safe.
4. **Build** the agent graph. Every tool in an agent links to every other tool, because
   anything one tool returns enters the model's context, and a prompt injection can bridge
   any two tools. This over-reports by design.
5. **Find** each agent's combinations of untrusted input, sensitive data and outbound channel.
6. **Diff** against `--base` and keep only new findings.
7. **Report** as terminal text, JSON, SARIF or a Markdown PR comment.

Scan reads files only. It never launches the MCP servers it inspects.

### Capabilities

| Label | Meaning |
| --- | --- |
| `reads_untrusted` | Takes in content outsiders can write: GitHub issues, web pages, email |
| `reads_sensitive` | Reaches secrets, private files or private data |
| `sends_external` | Can send data outside the system |
| `executes_code` | Can run commands; counts as all three unless restricted |
| `unknown` | Not recognized; never treated as safe |

Read-only modes are respected. For example, the GitHub server with `--read-only` or
`GITHUB_READ_ONLY=1` can't post comments, so it loses `sends_external`.

### Severity

| Severity | When |
| --- | --- |
| **high** | One agent has untrusted input, sensitive data and an outbound channel |
| **review** | A full path forms only if an `unknown` tool is counted |
| **info** | Two of the three are present, so one more tool would complete a path |

Finding IDs are a hash of the agent name and the tools on the path, not line numbers,
so reformatting a config doesn't make an old finding look new.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No new high findings |
| `1` | At least one new high finding |
| `2` | Secura itself failed (bad config, bad ref, crash). A failed scan never looks clean. |

### `secura.yml`

```yaml
agents:                 # optional; without it each config file is one agent
  triage-bot:
    servers: [github, filesystem, fetch]
labels:                 # add or correct capabilities, by server name or package
  internal-billing:
    capabilities: [reads_sensitive]
suppress:               # every suppression must include a reason
  - finding: f3a91c
    reason: Outbound access is limited to our own domain
trip:
  receiver_url: http://127.0.0.1:8787
  webhook_url: https://discord.com/api/webhooks/...   # optional
  ignore:               # known harmless callers of the receiver
    - user_agent: my-link-checker
      reason: nightly docs link check
```

Full reference: [docs/configuration.md](docs/configuration.md).

## GitHub Action

```yaml
# .github/workflows/secura.yml
on: pull_request
permissions:
  contents: read
  pull-requests: write
  security-events: write
jobs:
  secura:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: advikkbargotii/Secura/action@main
```

It runs `secura scan --base <PR base>`, posts or updates **one** PR comment showing the
path, the config lines behind it and what to change, and uploads SARIF to code scanning.
See [action/README.md](action/README.md).

## How Trip works

Trip uses two signals, because a stolen token sent to an attacker raises no alarm until
someone uses it:

| Decoy | Fires when | Notes |
| --- | --- | --- |
| Watched file (a stale `.env` backup) | The file is opened | Linux inotify only |
| Canary token inside that file | Anyone calls the decoy API with the token | Works anywhere the receiver is reachable |
| Canary URL in a decoy doc | The URL is fetched | Link checkers may hit it; use `trip.ignore` |

Placement follows the path: a filesystem tool gets a watched file in the folders it can
read; an outbound tool gets a canary URL where the agent reads; `executes_code` gets both.
Every alert is appended to `.secura/alerts.jsonl` and can be posted to a Discord or Slack
webhook. Each alert names the decoy, **the finding**, the signal and the time.

Decoys never contain working credentials. Tokens start with `secura_decoy_`, which can't
work anywhere and isn't any real provider's format.

### What Trip can't do

- **Silence isn't safety.** Trip only sees attacks that touch a decoy.
- **File-open alerts need Linux.** On macOS, run the agent in Docker
  (`examples/vulnerable-agent/Dockerfile`) or rely on the token and URL signals.
- **Trip detects; it doesn't block.**

More in [docs/limitations.md](docs/limitations.md).

## The demo

[`examples/vulnerable-agent`](examples/vulnerable-agent/) is both the main test case and the
pitch:

1. A triage agent has read-only `github` and `filesystem`. Scan reports **info**.
2. A PR adds `fetch`. Scan comments that the PR completes a path from issue text to local
   files to the internet.
3. `trip plan` and `trip apply` place a decoy in the folder the agent can read.
4. A malicious issue tells the agent to find `.env` backups and send them to an outside URL.
5. Trip alerts when the file is opened, and again when the stolen token is used. Both
   alerts name the finding from step 2.

Steps 4 and 5 run against a local fake attacker server, so nothing leaves the machine. A
scripted stand-in agent makes them repeatable in CI. `attack/ollama_agent.py` runs the
same scenario with a real local model through Ollama.

## Repo layout

```
src/secura/
  cli.py          the `secura` command
  core/           records, config parsers, labeler, agent graph       (README inside)
  scan/           path finder, PR diff, reporters                     (README inside)
  trip/           planner, decoys, watcher, receiver, alerts          (README inside)
  labels/         registry of known MCP servers (YAML)                (README inside)
action/           GitHub Action                                       (README inside)
examples/
  vulnerable-agent/  the demo                                         (README inside)
tests/            unit, fixture, PR diff, end-to-end and quiet tests  (README inside)
docs/             architecture, configuration, limitations            (README inside)
```

`scan` and `trip` both depend on `core` and never on each other. They communicate only
through the findings JSON file.

## Development

```bash
uv venv && source .venv/bin/activate
uv pip install -e ".[dev]"
pytest
ruff check . && ruff format --check .
```

## Status

| Version | Scope | State |
| --- | --- | --- |
| v0.1 | Scan: CLI, JSON/SARIF, `--base`, GitHub Action | Built |
| v0.2 | Trip, plus the Scan to Trip link and the end-to-end demo | Built |
| Later | Decoy MCP tool (off by default), hosted receiver | Not started |

Secura is free and has no paid dependencies. The only optional hosted piece, a remote alert
receiver for agents that run away from your machine, is not part of this repo yet.

## License

[MIT](LICENSE)
