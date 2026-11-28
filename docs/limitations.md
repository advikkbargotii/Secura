# Limitations

Read this before relying on Secura.

## Scan

- **Config only.** Scan sees what an MCP config declares, not what a server really does.
  A mislabeled server means a missed path or a false alarm. Unknown servers produce review
  findings, and labels can be corrected in `secura.yml`.
- **Coarse labels.** A capability is per server, not per tool or argument. Allowlists inside
  a server (for example a fetch proxy limited to one domain) aren't visible; suppress the
  finding with a reason.
- **Over-reports by design.** Every tool in an agent is treated as connected.
- **Formats.** `.mcp.json` and `.cursor/mcp.json` only. Other frameworks aren't supported yet.
- **No application code.** Scan doesn't look for bugs in your code.

## Trip

- **A silent Trip doesn't mean the agent is safe.** Trip only sees attacks that touch a decoy.
  An attacker who goes straight for a real secret raises nothing.
- **File-open detection is Linux only.** It relies on inotify. On macOS or Windows, run the
  agent in a Linux container, or rely on token and URL signals.
- **No per-process filtering for file opens.** inotify doesn't say which process opened a
  file, so a backup tool or a broad `grep -r` can open the decoy. Keep decoys out of the
  paths your normal tools walk, and run the quiet test.
- **The receiver must be reachable** for token and URL signals. For agents that run away
  from your machine, the receiver has to run somewhere they can reach.
- **Link checkers** may fetch canary URLs. Add them to `trip.ignore`.
- **Detection only.** Trip never blocks an action.

## Safety

- Decoys never contain working credentials. Tokens use the `secura_decoy_` prefix.
- Run the demo attack only against the included local servers, or targets you have
  permission to test.
