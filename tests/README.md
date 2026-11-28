# Tests

```bash
pytest            # everything
pytest -k e2e     # just the demo scenario
```

| File | Layer | What it proves |
| --- | --- | --- |
| `test_parsers.py` | Unit | Package extraction for npx/uvx/docker/node/url; malformed configs are rejected |
| `test_labeler.py` | Unit | Registry matching, read-only restrictions, overrides, `unknown` handling |
| `test_ids.py` | Unit | Finding IDs survive reordering and reformatting |
| `test_fixtures.py` | Fixture | Each config in `fixtures/` gives exactly the findings in its `expected.yaml`, with the right exit code |
| `test_diff.py` | PR diff | Old findings stay silent; a PR adding `fetch` reports only the new paths |
| `test_reporters.py` | Unit | SARIF, JSON and Markdown output |
| `test_trip.py` | Unit | Planning, apply/remove leaves nothing behind, receiver signals and ignore rules |
| `test_e2e.py` | End to end + quiet | The full demo with the scripted agent; a normal task fires no alerts |

## Fixtures

| Fixture | Expectation |
| --- | --- |
| `safe` | No findings |
| `full-path` | One high finding |
| `unknown-only` | Review, not high |
| `suppressed` | High, marked suppressed |
| `suppression-no-reason` | Exit code 2 |
| `malformed` | Exit code 2 |
| `cursor` | `.cursor/mcp.json` is read |
| `custom-agents` | `secura.yml` agents and label overrides |
| `exec-code` | A shell tool alone is a full path |

To add one, create `fixtures/<name>/` with a config and an `expected.yaml`:

```yaml
findings:
  - { severity: high, agent: mcp, tools: [github, filesystem] }
# or, for configs that must fail:
error: true
```

File-open detection is tested only on Linux (CI). On macOS that test is skipped, and the
end-to-end test checks the token signal only.

Any fixture failure blocks a release.
