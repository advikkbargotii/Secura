# Secura Scan GitHub Action

Runs `secura scan --base <PR base branch>` and, for findings the PR **newly** introduces:

- posts or updates **one** PR comment with the path, the config lines behind it and what to change
- uploads SARIF to GitHub code scanning
- fails the job on a new high finding (configurable)

## Usage

```yaml
name: Secura Scan
on: pull_request
permissions:
  contents: read
  pull-requests: write
  issues: write
  security-events: write
jobs:
  secura:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: advikkbargotii/Secura/action@main
        with:
          path: .
```

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Folder holding `.mcp.json` / `.cursor/mcp.json` / `secura.yml` |
| `base` | PR base branch | Git ref to compare against |
| `comment` | `true` | Post or update the PR comment |
| `upload-sarif` | `true` | Upload SARIF to code scanning |
| `fail-on-high` | `true` | Fail the job when the PR adds a high finding |
| `github-token` | `github.token` | Token used to comment |

Output `exit-code`: `0` no new high findings, `1` at least one, `2` the scan failed. A
failed scan always fails the job.

## Notes

- Free on GitHub's standard runners for public repos. No secrets or paid services needed.
- If a PR has no new findings and there's no earlier Secura comment, nothing is posted. If
  an earlier comment exists, it's updated to say the PR is now clean.
- SARIF upload needs code scanning, which is free for public repos. The step is
  `continue-on-error` so private repos without it still get the comment.
- This repo uses the Action on itself: [`.github/workflows/secura.yml`](../.github/workflows/secura.yml)
  scans `examples/vulnerable-agent` on PRs that touch its config.
