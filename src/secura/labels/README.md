# Label registry

[`registry.yaml`](registry.yaml) is a small hand-written list of common MCP servers and
their capabilities. Scan matches each server's **package name** against it (exact match or
a shell-style glob such as `@aws/*`).

```yaml
- id: github
  match: ["ghcr.io/github/github-mcp-server", "@modelcontextprotocol/server-github"]
  capabilities: [reads_untrusted, sends_external]
  restrict:                       # narrower labels when a read-only mode is on
    - when:
        args_any: ["--read-only"]
        env: { GITHUB_READ_ONLY: ["1", "true"] }
      capabilities: [reads_untrusted]
```

- `scope: positional` marks servers whose positional args are the folders they can read
  (used by Trip to place decoys).
- `capabilities: []` means known and harmless.
- Anything that matches nothing is `unknown`, and `unknown` is never treated as safe.

## Correcting a label

Locally, in your repo's `secura.yml`:

```yaml
labels:
  my-server:                 # server name or package
    capabilities: [reads_sensitive]
```

For everyone, open a PR to `registry.yaml`, and say where the capabilities come from
(the server's docs or source).
