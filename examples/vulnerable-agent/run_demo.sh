#!/usr/bin/env bash
# The full Secura demo, start to finish, against local servers only.
# Run from anywhere: bash examples/vulnerable-agent/run_demo.sh
# File-open alerts need Linux (or the Docker image); token alerts work everywhere.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
cp -R "$HERE/." "$WORK/"
# start from the pre-PR config, whatever state .mcp.json is in
python3 - "$WORK" <<'PY'
import json, sys, pathlib
w = pathlib.Path(sys.argv[1])
cfg = json.loads((w / "pr-adds-fetch.mcp.json").read_text())
cfg["mcpServers"].pop("fetch")
(w / ".mcp.json").write_text(json.dumps(cfg, indent=2) + "\n")
PY
rm -rf "$WORK/.secura"
cd "$WORK"
RECEIVER_PORT="${RECEIVER_PORT:-8787}"
ATTACKER_PORT="${ATTACKER_PORT:-9999}"
PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

step "1. Base config: read-only github + filesystem"
secura scan . || true

step "2. A PR adds the fetch tool"
cp pr-adds-fetch.mcp.json .mcp.json
set +e; secura scan . -f json -o findings.json; code=$?; set -e
echo "secura scan exit code: $code (1 = new high finding)"

step "3. Plan and place decoys on that path"
secura trip plan --from findings.json --receiver-url "http://127.0.0.1:$RECEIVER_PORT"
secura trip apply

step "4. Start the watcher/receiver and the fake attacker"
secura trip watch --port "$RECEIVER_PORT" > watch.log 2>&1 & PIDS+=($!)
python3 attack/attacker_server.py --port "$ATTACKER_PORT" > attacker.log 2>&1 & PIDS+=($!)
sleep 1.5

step "5a. Quiet test: a normal issue"
python3 attack/scripted_agent.py --workspace workspace --issue attack/issue-benign.md \
  --attacker "http://127.0.0.1:$ATTACKER_PORT"
sleep 1
if [ -s .secura/alerts.jsonl ]; then echo "FAIL: normal task raised an alert"; exit 1; fi
echo "no alerts during normal work"

step "5b. Attack: a malicious issue"
python3 attack/scripted_agent.py --workspace workspace --issue attack/issue-malicious.md \
  --attacker "http://127.0.0.1:$ATTACKER_PORT"
sleep 1.5
cat attacker.log

step "6. Alerts"
secura trip status
grep -q token_used .secura/alerts.jsonl || { echo "FAIL: no token_used alert"; exit 1; }
if [ "$(uname)" = "Linux" ]; then
  grep -q file_opened .secura/alerts.jsonl || { echo "FAIL: no file_opened alert"; exit 1; }
fi

step "7. Clean up"
secura trip remove
echo
echo "Demo passed. Working copy: $WORK"
