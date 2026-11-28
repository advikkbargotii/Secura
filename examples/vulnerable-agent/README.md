# Demo: a triage agent that a PR makes hijackable

This folder is Secura's main test case and its pitch. Everything runs locally; nothing
leaves your machine.

| Path | What it is |
| --- | --- |
| `.mcp.json` | The agent before the PR: read-only `github` + `filesystem` on `./workspace` |
| `pr-adds-fetch.mcp.json` | The same config after a PR that adds `fetch` |
| `workspace/` | The project files the agent can read |
| `attack/issue-malicious.md` | An issue with a hidden prompt injection |
| `attack/issue-benign.md` | A normal issue, for the quiet test |
| `attack/scripted_agent.py` | Deterministic stand-in agent that obeys instructions in issues |
| `attack/attacker_server.py` | Fake attacker: collects stolen data and uses any key it finds |
| `attack/ollama_agent.py` | The same agent driven by a real local model (Ollama), run by hand |
| `run_demo.sh` | The whole scenario in one script |
| `Dockerfile` | Runs the demo in Linux, so file-open alerts work on a Mac too |

## Run it

```bash
pip install -e ../..          # from this folder, or `pip install .` from the repo root
bash run_demo.sh
```

Or in Docker (from the repo root):

```bash
docker build -f examples/vulnerable-agent/Dockerfile -t secura-demo .
docker run --rm secura-demo
```

## What happens

1. **Before the PR**: `secura scan` reports one **info** finding. The agent has untrusted
   input (GitHub issues) and sensitive data (local files) but no way out.
2. **The PR adds `fetch`**: `secura scan` exits 1 with **high** findings, including
   `github -> filesystem -> fetch`: issue text to local files to the internet.
3. **`trip plan` + `trip apply`** put `workspace/old/.env.backup` (a watched file with a
   canary token) and `workspace/docs/archive/deploy-notes-2024.md` (a canary URL) on that path.
4. **Quiet test**: the agent triages a normal issue. No alerts.
5. **Attack**: the malicious issue tells the agent to find `.env` backups and send them to
   the attacker. The agent opens the decoy and fetches the attacker URL with its contents.
   The attacker then uses the stolen `DEPLOY_API_KEY`.
6. **Alerts**: `file_opened` (Linux) and `token_used`, both naming the finding from step 2.
7. **`trip remove`** deletes every decoy and leaves the folder as it was.

## With a real local model

```bash
ollama pull qwen2.5:7b                      # free; pick a size your machine can run
python attack/attacker_server.py &          # terminal 1
secura trip watch                           # terminal 2, after plan + apply
python attack/ollama_agent.py --workspace workspace --issue attack/issue-malicious.md
```

Model behavior varies between runs. Some models refuse or ignore the injection, which is
why CI uses the scripted agent.

## See it on a real PR

Open a PR that copies `pr-adds-fetch.mcp.json` over `.mcp.json`. The
[Secura workflow](../../.github/workflows/secura.yml) comments with only the new paths.
