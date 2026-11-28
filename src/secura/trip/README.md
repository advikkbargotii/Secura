# `secura.trip`

Secura Trip: decoys along risky paths, and alerts when a running agent touches one.
Trip reads Scan's findings JSON and nothing else from Scan.

| File | Purpose |
| --- | --- |
| `planner.py` | `trip plan`: proposes decoys for each high finding (and review, with `--include-review`). Proposes only |
| `decoys.py` | `trip apply` / `trip remove`: writes decoys, records them in `.secura/decoys.json`, removes them |
| `watcher.py` | Linux inotify watcher (via watchdog) that fires `file_opened` |
| `receiver.py` | Stdlib HTTP server. Any request carrying a decoy token fires `url_fetched` or `token_used` |
| `alerts.py` | Appends to `.secura/alerts.jsonl`, prints, and posts to a Discord or Slack webhook |
| `store.py` | Reads and writes everything under `.secura/` |

## Placement rules

| The path goes through | Decoy | Location |
| --- | --- | --- |
| A filesystem tool | Watched file with a canary token | `<folder the tool can read>/old/.env.backup` |
| An outbound tool | Doc with a canary URL | `<agent's folder>/docs/archive/deploy-notes-2024.md` |
| `executes_code` | Both | |

The watched file looks like a stale env backup. Its `DEPLOY_API_URL` points at the
receiver, so whoever uses the stolen `DEPLOY_API_KEY` raises `token_used`, even after the
data has left the machine.

## State in `.secura/`

| File | Contents |
| --- | --- |
| `plan.json` | Proposed decoys (`DecoyPlanFile`) |
| `decoys.json` | The manifest of every placed decoy (`Manifest`) |
| `alerts.jsonl` | One `Alert` per line |

## Rules that keep alerts trustworthy

- Decoys go where normal work has no reason to look, under plain names.
- Tokens use the obviously fake `secura_decoy_` prefix.
- `apply` refuses to overwrite an existing file. `status` and `remove` use `stat` only and
  never open a decoy, so Secura can't set off its own alerts.
- Repeated opens within 2 seconds count as one alert.
- `trip.ignore` in `secura.yml` lists harmless receiver callers by user agent or IP.
  inotify doesn't report which process opened a file, so file-open alerts can't be filtered
  by process.
